"""Command line: validate a saved model reply against a schema and policy."""

from __future__ import annotations

import argparse
import json
import sys

from .validator import Policy, load_json_file, validate_output


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="outputguard", description="Validate an LLM reply before using it.")
    p.add_argument("reply", nargs="?", help="file with the model reply (default: stdin)")
    p.add_argument("--schema", help="JSON Schema file")
    p.add_argument("--policy", help="policy JSON file (pii, secrets, banned_terms, banned_action, max_chars)")
    p.add_argument("--json", action="store_true", help="print the full result as JSON")
    args = p.parse_args(argv)

    text = open(args.reply, encoding="utf-8").read() if args.reply else sys.stdin.read()
    schema = load_json_file(args.schema) if args.schema else None
    policy = Policy.from_dict(load_json_file(args.policy)) if args.policy else Policy()
    result = validate_output(text, schema, policy)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    elif result.ok:
        note = " (personal data redacted)" if result.redacted else ""
        print(f"OK{note}")
        print(json.dumps(result.data, indent=2, ensure_ascii=False))
    else:
        print("REJECTED")
        for err in result.errors:
            print(f"  {err}")
    return 0 if result.ok else 1
