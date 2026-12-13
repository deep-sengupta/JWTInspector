import base64
import json
import math
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    recommendation: str


MAX_TOKEN_BYTES = 65536
MAX_JSON_DEPTH = 32
SENSITIVE_KEYS = {
    "password", "passwd", "secret", "clientsecret", "privatekey",
    "apikey", "accesstoken", "refreshtoken", "idtoken", "token",
}


def _sensitive_count(value: Any) -> int:
    if isinstance(value, list):
        return sum(_sensitive_count(item) for item in value)
    if not isinstance(value, dict):
        return 0
    count = 0
    for key, item in value.items():
        name = re.sub("[^a-z0-9]", "", key.lower())
        if name in SENSITIVE_KEYS or "password" in name:
            count += 1
        count += _sensitive_count(item)
    return count


def _check_depth(text: str) -> None:
    depth = 0
    quoted = escaped = False
    for char in text:
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted:
            if char in "[{":
                depth += 1
                if depth > MAX_JSON_DEPTH:
                    raise ValueError("JSON nesting limit exceeded")
            elif char in "]}":
                depth -= 1


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Non-finite JSON number")
    return number


DEFAULT_ALLOWED_ALGORITHMS = {
    "hs256",
    "hs384",
    "hs512",
    "rs256",
    "rs384",
    "rs512",
    "ps256",
    "ps384",
    "ps512",
    "es256",
    "es384",
    "es512",
    "eddsa",
}


def _decode_segment(value: str) -> bytes:
    if not value or re.fullmatch(r"[A-Za-z0-9_-]+", value) is None:
        raise ValueError("Invalid Base64URL segment")

    if len(value) % 4 == 1:
        raise ValueError("Invalid Base64URL segment length")

    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (ValueError, UnicodeEncodeError, base64.binascii.Error) as exc:
        raise ValueError("Invalid Base64URL segment") from exc


def _reject_invalid_json_constant(value: str) -> Any:
    raise ValueError(f"Invalid JSON numeric constant: {value}")


def _reject_duplicate_json_key(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key}")
        result[key] = value
    return result


def _parse_json_segment(value: str) -> Any:
    decoded = _decode_segment(value)
    try:
        text = decoded.decode("utf-8")
        _check_depth(text)
        return json.loads(
            text,
            parse_float=_finite_float,
            parse_constant=_reject_invalid_json_constant,
            object_pairs_hook=_reject_duplicate_json_key,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("Invalid JWT encoding or JSON") from exc


def decode_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any], str]:
    if len(token) > MAX_TOKEN_BYTES or not token.isascii():
        raise ValueError("Expected an ASCII JWT of at most 65536 bytes")
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("JWT must contain exactly three segments")
    try:
        header = _parse_json_segment(parts[0])
        payload = _parse_json_segment(parts[1])
        if parts[2]:
            _decode_segment(parts[2])
    except ValueError as exc:
        raise ValueError("Invalid JWT encoding or JSON") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWT header and payload must be JSON objects")
    return header, payload, parts[2]


def _finding(severity: str, title: str, detail: str, recommendation: str) -> Finding:
    return Finding(severity, title, detail, recommendation)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    if not _is_number(value):
        return False
    try:
        return math.isfinite(value)
    except (OverflowError, ValueError):
        return False


def _is_valid_audience(value: Any) -> bool:
    return isinstance(value, str) or (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(item, str) for item in value)
    )


def analyze_jwt(
    token: str,
    allowed_algorithms: set[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[Finding]]:
    header, payload, signature = decode_jwt(token)
    findings: list[Finding] = []
    allowed = (
        {algorithm.lower() for algorithm in DEFAULT_ALLOWED_ALGORITHMS}
        if allowed_algorithms is None
        else {algorithm.lower() for algorithm in allowed_algorithms}
    )
    raw_algorithm = header.get("alg")
    algorithm = raw_algorithm.lower() if isinstance(raw_algorithm, str) else ""

    if not isinstance(raw_algorithm, str) or not raw_algorithm.strip():
        findings.append(
            _finding(
                "CRITICAL",
                "Unsafe signing algorithm",
                "The token does not declare a valid signing algorithm.",
                "Require an explicit allowlisted signing algorithm and reject missing or malformed alg values.",
            )
        )
    elif algorithm == "none":
        findings.append(
            _finding(
                "CRITICAL",
                "Unsafe signing algorithm",
                "The token declares alg=none.",
                "Reject unsigned JWTs unless an explicitly separate, trusted protocol requires them.",
            )
        )
    elif algorithm not in allowed:
        findings.append(
            _finding(
                "HIGH",
                "Unexpected signing algorithm",
                "The declared algorithm is outside the configured allowlist.",
                "Accept only algorithms explicitly approved for the token's trust boundary.",
            )
        )
    elif algorithm.startswith("hs"):
        findings.append(
            _finding(
                "INFO",
                "HMAC signing algorithm",
                "The token declares an HMAC algorithm.",
                "Use a high-entropy secret and never reuse it across unrelated trust boundaries.",
            )
        )

    if not signature:
        findings.append(
            _finding(
                "CRITICAL",
                "Missing signature",
                "The JWT has an empty signature segment.",
                "Require cryptographic signature verification before accepting claims.",
            )
        )

    now = int(datetime.now(timezone.utc).timestamp())

    exp = payload.get("exp")
    if exp is None:
        findings.append(
            _finding(
                "MEDIUM",
                "Missing expiration",
                "No exp claim is present.",
                "Use short-lived access tokens with explicit expiration.",
            )
        )
    elif not _is_finite_number(exp):
        findings.append(
            _finding(
                "HIGH",
                "Invalid expiration type",
                "The exp claim is not a finite numeric value.",
                "Validate registered claim types before using them.",
            )
        )
    elif exp <= now:
        findings.append(
            _finding(
                "HIGH",
                "Expired token",
                "The exp timestamp has been reached.",
                "Reject expired tokens during validation.",
            )
        )

    registered_claim_rules = [
        (
            "iss",
            "MEDIUM",
            "Missing issuer",
            "Validate iss against a trusted issuer.",
            lambda value: isinstance(value, str),
            "The iss claim must be a string.",
        ),
        (
            "aud",
            "MEDIUM",
            "Missing audience",
            "Validate aud against the intended service.",
            _is_valid_audience,
            "The aud claim must be a string or a non-empty array of strings.",
        ),
        (
            "sub",
            "LOW",
            "Missing subject",
            "Use a stable subject identifier when authorization depends on identity.",
            lambda value: isinstance(value, str),
            "The sub claim must be a string.",
        ),
        (
            "iat",
            "LOW",
            "Missing issued-at timestamp",
            "Include iat when token age or issuance time matters.",
            _is_finite_number,
            "The iat claim must be a finite numeric value.",
        ),
        (
            "nbf",
            "LOW",
            "Missing not-before timestamp",
            "Use nbf when a token must not become valid before a specific time.",
            _is_finite_number,
            "The nbf claim must be a finite numeric value.",
        ),
    ]

    for claim, severity, missing_title, recommendation, validator, invalid_detail in registered_claim_rules:
        if claim not in payload:
            if claim != "nbf":
                findings.append(_finding(severity, missing_title, f"No {claim} claim is present.", recommendation))
            continue

        if not validator(payload[claim]):
            findings.append(_finding("HIGH", f"Invalid {claim} claim type", invalid_detail, "Validate registered claim types before using them."))

    iat = payload.get("iat")
    if _is_finite_number(exp) and _is_finite_number(iat):
        lifetime = exp - iat
        if lifetime <= 0:
            findings.append(
                _finding(
                    "HIGH",
                    "Invalid token lifetime",
                    "exp is not later than iat.",
                    "Ensure token lifetime values are logically consistent.",
                )
            )
        elif lifetime > 86400:
            findings.append(
                _finding(
                    "MEDIUM",
                    "Long token lifetime",
                    f"The token lifetime is approximately {lifetime / 86400:.1f} days.",
                    "Prefer short-lived access tokens and rotate refresh tokens.",
                )
            )

    nbf = payload.get("nbf")
    if _is_finite_number(nbf) and nbf > now:
        findings.append(
            _finding(
                "HIGH",
                "Token not yet valid",
                "The nbf timestamp is in the future.",
                "Reject the token until its not-before time has been reached.",
            )
        )

    exposed = _sensitive_count(payload)
    if exposed:
        findings.append(
            _finding(
                "HIGH",
                "Sensitive data in claims",
                f"Potentially sensitive claims detected: {exposed}.",
                "Never place credentials or reusable secrets in JWT payloads.",
            )
        )

    if "jku" in header:
        findings.append(
            _finding(
                "HIGH",
                "External JWK URL present",
                "The token contains a jku header that can influence key retrieval.",
                "Resolve keys only from a strict trusted allowlist.",
            )
        )

    if "jwk" in header:
        findings.append(
            _finding(
                "HIGH",
                "Embedded JWK present",
                "The token supplies a JSON Web Key in its header.",
                "Do not blindly trust keys supplied by an untrusted token.",
            )
        )

    kid = header.get("kid")
    if isinstance(kid, str) and kid and re.search(r"(?:\.\.|[/\\])", kid):
        findings.append(
            _finding(
                "HIGH",
                "Suspicious key identifier",
                "The kid value contains path-like characters.",
                "Treat kid only as an identifier and resolve it through a trusted key set.",
            )
        )

    if "typ" not in header:
        findings.append(
            _finding(
                "LOW",
                "Missing token type",
                "No typ header is present.",
                "Validate token type when multiple JWT profiles are accepted.",
            )
        )
    elif not isinstance(header["typ"], str):
        findings.append(
            _finding(
                "HIGH",
                "Invalid typ header type",
                "The typ header must be a string when present.",
                "Validate JWT header parameter types before using them.",
            )
        )

    return header, payload, findings


def findings_to_dict(findings: list[Finding]) -> list[dict[str, str]]:
    return [asdict(finding) for finding in findings]
