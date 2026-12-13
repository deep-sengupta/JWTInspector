import argparse
import json
import sys
from pathlib import Path
from typing import BinaryIO

from .core import DEFAULT_ALLOWED_ALGORITHMS, MAX_TOKEN_BYTES, analyze_jwt, findings_to_dict


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
WARNING = "Unverified token. Signature authenticity has not been checked."


def _read_token(stream: BinaryIO) -> str:
    data = stream.read(MAX_TOKEN_BYTES + 3)
    if data.endswith(b"\n"):
        data = data[:-1].removesuffix(b"\r")
    if len(data) > MAX_TOKEN_BYTES:
        raise ValueError(f"Token exceeds {MAX_TOKEN_BYTES} bytes")
    if not data.isascii():
        raise ValueError("Expected an ASCII JWT")
    return data.decode("ascii")


def _display(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, allow_nan=False)


def main() -> int:
    parser = argparse.ArgumentParser(prog="jwtinspector", description="JWT security posture analyzer",
                                     allow_abbrev=False)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--token", help="JWT to inspect (prefer --stdin for secrets)")
    source.add_argument("--file", type=Path, help="Read a JWT from a file")
    source.add_argument("--stdin", action="store_true", help="Read a JWT from standard input until EOF")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    parser.add_argument("--show-claims", action="store_true", help="Include the full header and payload, including secrets")
    parser.add_argument("--allow-alg", action="append", type=str.lower, metavar="ALG",
                        help="Allowed signing algorithm (repeat to allow several)")
    parser.add_argument("--fail-on", type=str.upper, choices=SEVERITIES,
                        help="Exit 1 for findings at or above this severity")
    args = parser.parse_args()

    allowed = set(args.allow_alg) if args.allow_alg else DEFAULT_ALLOWED_ALGORITHMS
    if any(not alg.strip() or alg == "none" for alg in allowed):
        parser.error("Expected a nonempty signing algorithm other than none")

    try:
        token = args.token
        if args.file:
            with args.file.open("rb") as stream:
                token = _read_token(stream)
        elif args.stdin:
            token = _read_token(sys.stdin.buffer)
        header, payload, findings = analyze_jwt(token, allowed_algorithms=allowed)
    except OSError:
        print("error: unable to read token input", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        report = {
            "signature_verified": False,
            "warning": WARNING,
            "allowed_algorithms": sorted(allowed),
            "header": header if args.show_claims else {},
            "payload": payload if args.show_claims else {},
            "claims_redacted": not args.show_claims,
            "findings": findings_to_dict(findings),
        }
        print(json.dumps(report, indent=2, allow_nan=False))
    else:
        print("JWTInspector")
        print(WARNING)
        print("Allowed algorithms:", _display(sorted(allowed)))
        if args.show_claims:
            print("Header:", _display(header))
            print("Payload:", _display(payload))
        else:
            print("Header and payload redacted. Use --show-claims to display them.")
        if not findings:
            print("No findings.")
        for finding in sorted(findings, key=lambda item: SEVERITIES.index(item.severity)):
            print(f"[{finding.severity}] {finding.title}")
            print(f"  {finding.detail}")
            print(f"  Recommendation: {finding.recommendation}")

    if args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(item.severity) <= threshold for item in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
