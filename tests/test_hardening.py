import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from jwt_audit.core import MAX_JSON_DEPTH, MAX_TOKEN_BYTES, analyze_jwt, decode_jwt


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def token(payload, algorithm="RS256"):
    header = {"alg": algorithm, "typ": "JWT", "kid": "private-id"}
    return ".".join([encode(json.dumps(header).encode()), encode(json.dumps(payload).encode()), "YQ"])


def cli(*args, data=b""):
    return subprocess.run(
        [sys.executable, "-m", "jwt_audit.cli", *args],
        input=data, capture_output=True, timeout=5,
    )


class HardeningTests(unittest.TestCase):
    def test_redaction_and_nested_detection(self):
        value = token({"sub": "private-user", "nested": [{"apiKey": "private-secret"}]})
        for flags in [[], ["--json"]]:
            result = cli("--stdin", *flags, data=value.encode() + b"\r\n")
            self.assertEqual(result.returncode, 0)
            self.assertNotIn(b"private-", result.stdout + result.stderr)
            self.assertIn(b"Sensitive data in claims", result.stdout)
            self.assertIn(b"Unverified token", result.stdout)
        report = json.loads(result.stdout)
        self.assertFalse(report["signature_verified"])
        self.assertTrue(report["claims_redacted"])
        self.assertEqual(report["payload"], {})

    def test_explicit_output_is_escaped(self):
        payload = {"sub": "a\n\x1b\u202eb"}
        value = token(payload)
        result = cli("--token", value, "--show-claims")
        self.assertEqual(result.returncode, 0)
        self.assertNotIn(b"\x1b", result.stdout)
        self.assertIn(b"\\u001b", result.stdout)
        report = json.loads(cli("--token", value, "--json", "--show-claims").stdout)
        self.assertEqual(report["payload"], payload)
        self.assertFalse(report["claims_redacted"])

    def test_policy_threshold(self):
        for flags in [[], ["--json"]]:
            args = ["--token", token({}), "--allow-alg", "ES256", *flags]
            self.assertEqual(cli(*args, "--fail-on", "high").returncode, 1)
            self.assertEqual(cli(*args, "--fail-on", "critical").returncode, 0)
            self.assertEqual(cli(*args, "--allow-alg", "RS256", "--fail-on", "HIGH").returncode, 0)
            self.assertEqual(cli(*args, "--fail-on", "medium").returncode, 1)

    def test_invalid_input(self):
        for data in [b"invalid", b"\xff", b"x" * (MAX_TOKEN_BYTES + 1)]:
            result = cli("--stdin", data=data)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(b"Traceback", result.stderr)

    def test_file_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "token"
            path.write_text(token({}), encoding="ascii")
            self.assertEqual(cli("--file", str(path)).returncode, 0)
            path.write_bytes(b"x" * (MAX_TOKEN_BYTES + 1))
            self.assertEqual(cli("--file", str(path)).returncode, 2)

    def test_depth_and_quoted_delimiters(self):
        payload = {"text": '"\\' + "[" * 100}
        for _ in range(MAX_JSON_DEPTH - 1):
            payload = {"nested": payload}
        self.assertEqual(decode_jwt(token(payload))[1], payload)
        with self.assertRaises(ValueError):
            decode_jwt(token({"nested": payload}))

    def test_api_limits_and_algorithm_policy(self):
        with self.assertRaises(ValueError):
            decode_jwt(" " * MAX_TOKEN_BYTES + token({}))
        for raw in [b'{"x":1e999}', b'{"x":1,"x":2}']:
            with self.assertRaises(ValueError):
                decode_jwt("e30." + encode(raw) + ".YQ")
        _, _, findings = analyze_jwt(token({}), allowed_algorithms=set())
        self.assertIn("Unexpected signing algorithm", [item.title for item in findings])
