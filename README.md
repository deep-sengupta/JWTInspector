# JWTInspector

JWTInspector is a lightweight Python security tool for analyzing JSON Web Tokens (JWTs) and identifying risky token configurations through static inspection.

## Features

- JWT header and payload decoding
- Configurable signing algorithm allowlist
- Missing, expired, and invalid claim detection
- Token lifetime analysis
- Nested sensitive-data detection
- JKU, embedded JWK, and suspicious `kid` warnings
- Default sensitive-data redaction
- Strict input validation and resource limits
- JSON output and severity-based CI/CD integration

## Installation

Requires Python 3.10 or later. No third-party runtime dependencies.

```bash
git clone https://github.com/deep-sengupta/JWTInspector.git
cd JWTInspector
python -m pip install -e .
```

## Usage

```bash
jwtinspector --token 'HEADER.PAYLOAD.SIGNATURE'
jwtinspector --file token.txt
jwtinspector --stdin < token.txt
jwtinspector --file token.txt --json
jwtinspector --file token.txt --show-claims
jwtinspector --file token.txt --allow-alg RS256
jwtinspector --file token.txt --fail-on HIGH
```

Run `jwtinspector --help` for all available options.

## Example Output

```text
JWTInspector
Unverified token. Signature authenticity has not been checked.
Allowed algorithms: ["rs256"]
Header and payload redacted. Use --show-claims to display them.
[MEDIUM] Long token lifetime
  The token lifetime is approximately 2.0 days.
  Recommendation: Prefer short-lived access tokens and rotate refresh tokens.
```

## Security

- Maximum token size of 64 KiB
- Maximum JSON nesting depth of 32 levels
- Strict Base64URL and JSON validation
- Duplicate JSON key rejection
- Header and payload redaction by default
- Safe terminal output

Prefer `--stdin` when handling sensitive tokens. Use `--show-claims` only in trusted environments.

## CI/CD Integration

```bash
jwtinspector --stdin --json --fail-on HIGH < token.txt
```

| Exit Code | Description |
|---|---|
| `0` | Inspection completed without triggering the failure threshold |
| `1` | Findings met or exceeded the configured severity threshold |
| `2` | Invalid input or arguments |

Supported severity levels are `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, and `INFO`.

## Testing

```bash
python -m unittest discover -s tests -v
```

## Scope

JWTInspector performs static JWT inspection. It does not verify cryptographic signatures or establish token authenticity.

Only inspect tokens you are authorized to analyze. Never use inspection results alone to make authentication or authorization decisions.
