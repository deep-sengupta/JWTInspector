import argparse
import json
import sys
from pathlib import Path
from .core import analyze_jwt, findings_to_dict


def main() -> int:
    parser = argparse.ArgumentParser(prog="jwtinspector", description="JWT security posture analyzer")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--token", help="JWT to inspect")
    source.add_argument("--file", type=Path, help="Read a JWT from a file")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = parser.parse_args()

    token = args.token
    if args.file:
        try:
            token = args.file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    try:
        header, payload, findings = analyze_jwt(token)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"header": header, "payload": payload, "findings": findings_to_dict(findings)}, indent=2))
        return 0

    print("JWTInspector")
    print("=" * 48)
    print(f"Algorithm : {header.get('alg', '<missing>')}")
    print(f"Type      : {header.get('typ', '<missing>')}")
    print(f"Issuer    : {payload.get('iss', '<missing>')}")
    print(f"Audience  : {payload.get('aud', '<missing>')}")
    print(f"Subject   : {payload.get('sub', '<missing>')}")
    print()
    if not findings:
        print("No findings.")
        return 0

    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    for finding in sorted(findings, key=lambda item: rank.get(item.severity, 9)):
        print(f"[{finding.severity}] {finding.title}")
        print(f"  {finding.detail}")
        print(f"  Recommendation: {finding.recommendation}")
        print()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
