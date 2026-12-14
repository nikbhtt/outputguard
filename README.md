# outputguard

Check what a language model sends back before the rest of your code trusts it. outputguard pulls the JSON out of the reply, validates it against a schema, catches personal data, leaked keys and banned phrases, and can ask the model to try again with precise feedback.

Demo and open-source project. Pure Python, no runtime dependencies.

## The problem

Apps increasingly let an LLM fill in structured data: ticket triage, form extraction, product tagging, agent tool calls. The reply is untrusted input. It can be wrapped in prose, miss required fields, invent values outside the allowed set, or repeat a customer's phone number into a field that ends up in logs or analytics. Sometimes it echoes an API key it saw in context. Code that does `json.loads(reply)` and carries on ships all of that straight through.

## What it does

```
model reply ──► extract JSON ──► schema check ──► content rules ──► ok / redacted / rejected
                                                                         │
                         retry with feedback (paths and rule names only) ◄┘
```

* **Extract.** Finds the JSON in a ```json fence, in a bare reply, or inside surrounding prose, and handles braces inside strings.
* **Schema.** A dependency-free subset of JSON Schema: `type` (including unions like `["string","null"]`), `enum`, `const`, `required`, `properties`, `additionalProperties: false`, `items`, `minItems`/`maxItems`, `minLength`/`maxLength`, `pattern`, `minimum`/`maximum`, and the `email` and `date` formats. Every error comes with its JSON path, for example `$.priority: above maximum 4`.
* **Content rules** run on every string value:
  * personal data: emails, phone numbers, IPv4 addresses, and card numbers, which must pass the Luhn check;
  * secrets: AWS access keys, GitHub tokens, `sk-` style API keys, and private key blocks;
  * banned terms from your policy, such as promises the business can't make. These are matched on word boundaries, so "legal advice" does not flag "paralegal advices".

  Each category can be set to `reject`, `redact` or `allow`.
* **Redact.** Masked values become `[REDACTED:email]` and so on. The schema is checked again afterwards, because masking changes lengths.
* **Retry.** `run_with_retries` calls your model function, validates the reply and, on failure, appends a feedback message listing each problem. The feedback names the path and the rule, never the value, so a detected phone number or key is not pasted back into the conversation.

## Quick start

```bash
pip install -e ".[dev]"
ARGS="--schema examples/ticket_schema.json --policy examples/policy.json"
outputguard examples/good_reply.txt $ARGS    # OK
outputguard examples/pii_reply.txt  $ARGS    # OK (personal data redacted)
outputguard examples/bad_reply.txt  $ARGS    # REJECTED, exit code 1
```

```
REJECTED
  $.category: must be one of ['billing', 'delivery', 'account', 'technical', 'other']
  $.priority: above maximum 4
  $: unexpected field 'extra'
  $.summary: contains secret (api_key)
  $.summary: contains banned term (guaranteed refund)
```

In code, with any model client:

```python
from outputguard import Policy, run_with_retries

def call_model(messages):           # wrap OpenAI, Anthropic, a local model...
    return client.chat(messages)    # must return the reply text

outcome = run_with_retries(call_model,
                           [{"role": "user", "content": ticket_text}],
                           schema=ticket_schema,
                           policy=Policy(pii="redact", secrets="reject",
                                         banned_terms=["guaranteed refund"]),
                           max_attempts=3)
if outcome.ok:
    save(outcome.data)
else:
    send_to_human(outcome.errors)
```

## Design choices

* **No dependencies.** The schema subset covers what structured LLM output needs, and the whole check can be read in one sitting by a security reviewer. If you need full JSON Schema drafts, swap in `jsonschema` behind the same `validate` function.
* **Feedback is value-free.** Retry prompts say *where* and *what kind*, never *what*. Feeding a leaked secret back to the model would spread it further.
* **Validate after redaction.** A masked field can break a length rule. It is better to reject than to hand back data that no longer fits the contract.
* **Validated card numbers only.** Long digit runs like order IDs are common. Requiring a Luhn pass keeps false alarms down, and a card match also stops the same digits being reported as a phone number.

## Limits

* Patterns are tuned for common formats. Names and postal addresses need an NER model, and phone detection can flag other 10-digit numbers.
* Banned terms are exact phrases, not a toxicity model. A classifier can be plugged in as another content rule.
* The schema subset has no `$ref`, `oneOf` or `allOf`.

## Tests

`pytest -q` runs 15 tests. They cover extraction, schema paths and types, redaction compared with rejection, Luhn, secret patterns, word-boundary banned terms, size limits, retry recovery and give-up, feedback that never repeats a secret, a redaction that breaks the schema, and the CLI. CI runs them on Python 3.10 and 3.12, then runs the CLI on the three example replies and fails if the bad one is accepted.

All example data is made up.

## License

MIT
