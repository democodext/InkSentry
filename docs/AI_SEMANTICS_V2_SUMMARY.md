# AI Semantics V2

## What was added

AI extraction now returns typed semantic claims rather than verdicts. The adapter checks each quoted claim against the scrubbed input and drops claims whose quote is not present. AI-derived findings are capped at Medium severity and cannot independently cause a High Risk verdict. With `INKSENTRY_AI_SEMANTIC_V2` enabled, verified claims can be mapped to supporting findings; the setting defaults to `false`, and `ai_provider=none` remains deterministic.

## Measured vs not measured

Seven hand-picked live Gemini cases were run with `gemini-3.5-flash-lite`. All returned `used_ai=True` after per-claim dropping; latency ranged from 1.2–5.1 seconds. The benign college-fest case produced no AI finding, the injection case did not lower the verdict, and the benign post-offer PAN case returned `NEEDS VERIFICATION`. The onboarding case produced no `OPP_AI_FEE_DEMAND`. By code mapping, identity-document claims map to sensitive-request findings, while fee-demand findings require fee, equipment-purchase, or cheque-overpayment/refund claim types; the returned claim list was not captured here, so the exact reason for that case cannot be confirmed.

These seven hand-picked cases are not a benchmark. Benchmark numbers are unchanged with AI off.

## Enablement and limits

Set `INKSENTRY_AI_SEMANTIC_V2=true` and configure a supported non-`none` provider plus `INKSENTRY_AI_API_KEY` in the backend environment. No provider key is included here.

The Gemini adapter defaults to `gemini-3.5-flash-lite`; `INKSENTRY_AI_MODEL` overrides the model. Gemini requests use a claims-only response schema, while OpenAI retains its strict-schema request path.

No improvement with a live AI provider has been measured. Concurrency and latency work, plain-text “not applicable” handling, and a fresh held-out evaluation set are still outstanding. The benchmark comparison above measures unchanged behavior with AI off; it is not evidence of live-provider accuracy.
