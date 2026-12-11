#!/usr/bin/env python3
"""jwtpeek: Zero-dependency offline JWT decoder & secret-leak scanner CLI."""
import argparse
import base64
import json
import re
import sys
import time

SECRET_PATTERNS = [
    ("AWS_ACCESS_KEY", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GITHUB_TOKEN", re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}")),
    ("GOOGLE_API_KEY", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]


def _b64json(seg: str) -> dict:
    padded = seg + "=" * (-len(seg) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))


def inspect_jwt(token: str) -> dict:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("JWT must have 3 dot-separated parts")
    header, payload = _b64json(parts[0]), _b64json(parts[1])
    warnings = []
    if str(header.get("alg", "")).lower() == "none":
        warnings.append("CRITICAL: alg=none bypass risk")
    if not parts[2]:
        warnings.append("CRITICAL: missing signature segment")
    if isinstance(payload.get("exp"), (int, float)) and payload["exp"] < time.time():
        warnings.append("WARN: token is expired")
    return {"header": header, "payload": payload, "warnings": warnings}


def scan_secrets(text: str) -> list[str]:
    return [name for name, rx in SECRET_PATTERNS if rx.search(text)]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Offline JWT & secret leak inspector.")
    parser.add_argument("input", help="JWT string or log text to inspect")
    args = parser.parse_args(argv)
    if args.input.count(".") == 2 and " " not in args.input.strip():
        print(json.dumps(inspect_jwt(args.input), indent=2, ensure_ascii=False))
    else:
        print(json.dumps({"detected_secrets": scan_secrets(args.input)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
