import json
from pathlib import Path

import pytest

from outputguard import Policy, run_with_retries, validate_output
from outputguard.cli import main
from outputguard.content import luhn_ok, scan
from outputguard.extract import ExtractError, extract_json
from outputguard.schema import validate

EX = Path(__file__).resolve().parent.parent / "examples"
SCHEMA = json.loads((EX / "ticket_schema.json").read_text())
POLICY = Policy.from_dict(json.loads((EX / "policy.json").read_text()))


def test_extract_from_fence_prose_and_nested_braces():
    assert extract_json('Here:\n```json\n{"a": 1}\n```\nthanks') == {"a": 1}
    assert extract_json('Result -> {"a": {"b": "x}y"}} done') == {"a": {"b": "x}y"}}
    assert extract_json("[1, 2]") == [1, 2]
    with pytest.raises(ExtractError):
        extract_json("I could not do that.")


def test_schema_reports_every_problem_with_paths():
    errors = validate({"category": "refund", "priority": 7, "summary": "short", "extra": 1}, SCHEMA)
    joined = "\n".join(errors)
    assert "$.category: must be one of" in joined
    assert "$.priority: above maximum 4" in joined
    assert "$.summary: shorter than 10" in joined
    assert "unexpected field 'extra'" in joined


def test_schema_types_bool_is_not_integer_and_nullable_union():
    assert validate(True, {"type": "integer"}) == ["$: expected integer, got boolean"]
    assert validate(None, {"type": ["string", "null"]}) == []
    assert validate([1, "x"], {"type": "array", "items": {"type": "integer"}}) == ["$[1]: expected integer, got string"]
    assert validate("2026-02-30", {"type": "string", "format": "date"}) != []


def test_good_reply_passes_unchanged():
    r = validate_output((EX / "good_reply.txt").read_text(), SCHEMA, POLICY)
    assert r.ok and not r.redacted
    assert r.data["order_id"] == "ORD-104233"


def test_pii_is_redacted_when_policy_says_redact():
    r = validate_output((EX / "pii_reply.txt").read_text(), SCHEMA, POLICY)
    assert r.ok and r.redacted
    s = r.data["summary"]
    assert "priya.s@example.com" not in s and "98765" not in s
    assert "[REDACTED:email]" in s and "[REDACTED:phone]" in s


def test_pii_rejected_when_policy_says_reject():
    r = validate_output((EX / "pii_reply.txt").read_text(), SCHEMA, Policy(pii="reject"))
    assert not r.ok
    assert any("personal data" not in e and "pii (email)" in e for e in r.errors)


def test_bad_reply_rejected_with_secret_and_banned_term_but_no_values_leaked():
    r = validate_output((EX / "bad_reply.txt").read_text(), SCHEMA, POLICY)
    assert not r.ok
    text = "\n".join(r.errors)
    assert "secret (api_key)" in text and "banned term (guaranteed refund)" in text
    assert "sk-test" not in text  # feedback never repeats the secret


def test_card_numbers_need_luhn():
    assert luhn_ok("4111111111111111")
    kinds = {f.kind for f in scan({"x": "card 4111 1111 1111 1111"})}
    assert "card" in kinds and "phone" not in kinds
    assert "card" not in {f.kind for f in scan({"x": "ref 4111 1111 1111 1112"})}


def test_secrets_detected():
    found = {f.kind for f in scan(["AKIAABCDEFGHIJKLMNOP", "ghp_" + "a" * 36, "-----BEGIN PRIVATE KEY-----"])}
    assert found == {"aws_access_key", "github_token", "private_key"}


def test_banned_terms_respect_word_boundaries():
    p = Policy(banned_terms=["legal advice"])
    assert not validate_output('{"t": "This is Legal Advice."}', None, p).ok
    assert validate_output('{"t": "paralegal advices"}', None, p).ok


def test_max_chars_and_invalid_policy():
    assert not validate_output("{" + " " * 50 + "}", None, Policy(max_chars=10)).ok
    with pytest.raises(ValueError):
        Policy(pii="ignore")


def test_retry_fixes_reply_and_feedback_has_no_secret():
    replies = iter([
        (EX / "bad_reply.txt").read_text(),
        (EX / "good_reply.txt").read_text(),
    ])
    seen = []

    def fake_model(history):
        seen.append(history)
        return next(replies)

    out = run_with_retries(fake_model, [{"role": "user", "content": "Triage this ticket"}], SCHEMA, POLICY)
    assert out.ok and len(out.attempts) == 2
    second_call = json.dumps(seen[1])
    assert "must be one of" in second_call
    assert "sk-test" not in second_call and "guaranteed refund. Debug" not in second_call


def test_retry_gives_up_after_max_attempts():
    out = run_with_retries(lambda h: "no json here", [{"role": "user", "content": "x"}], SCHEMA, POLICY, max_attempts=3)
    assert not out.ok and len(out.attempts) == 3
    assert "no valid JSON" in out.errors[0]


def test_redaction_that_breaks_schema_is_reported():
    schema = {"type": "object", "properties": {"note": {"type": "string", "maxLength": 20}}}
    r = validate_output('{"note": "mail a@b.co"}', schema, Policy(pii="redact"))
    assert not r.ok and "longer than 20" in r.errors[0]


def test_cli(capsys):
    args = ["--schema", str(EX / "ticket_schema.json"), "--policy", str(EX / "policy.json")]
    assert main([str(EX / "good_reply.txt")] + args) == 0
    assert main([str(EX / "bad_reply.txt")] + args) == 1
    capsys.readouterr()
    assert main([str(EX / "pii_reply.txt"), "--json"] + args) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["redacted"] is True and "priya" not in json.dumps(out["data"])
