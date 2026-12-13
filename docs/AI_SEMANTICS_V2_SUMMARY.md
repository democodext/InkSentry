# AI Semantics V2

## What was added

AI extraction now returns typed semantic claims rather than verdicts. The adapter checks each quoted claim against the scrubbed input and drops claims whose quote is not present. AI-derived findings are capped at Medium severity and cannot independently cause a High Risk verdict. With `INKSENTRY_AI_SEMANTIC_V2` enabled, verified claims can be mapped to supporting findings; the setting defaults to `false`, and `ai_provider=none` remains deterministic.

## What was measured

The backend test suite grew from 198 baseline tests to 220, and the latest full run passed all 220 (one Starlette/httpx deprecation warning). With AI disabled and the V2 flag off, saved Phase 4a benchmark verdicts had **zero changes** against Phase 3: 120 development cases, 24 Phase 7 held-out cases, and 22 Phase 9 cases.

Recorded Phase 4a results with AI off:

- Development set: strict recall 88.71%, caution-inclusive recall 98.39%, 0 false positives.
- Phase 7 held-out: strict and caution-inclusive recall 100%, 0 false positives.
- Phase 9 held-out: strict recall 90%, caution-inclusive recall 100%, 0 false positives. The set includes outage cases; excluding those, its unable-to-verify rate was 0%.

The H-SCM-07 mock test returned **HIGH RISK / SUSPICIOUS**. Its findings were deterministic `PROGRAM_FEE_DISCLOSURE` (Moderate) plus AI `OPP_AI_FEE_DEMAND` and `OPP_AI_PRESSURE_CUE` (both Moderate, AI source). The deterministic finding supplied the non-AI support required by policy.

## Enablement and limits

Set `INKSENTRY_AI_SEMANTIC_V2=true` and configure a supported non-`none` provider plus `INKSENTRY_AI_API_KEY` in the backend environment. No provider key is included here.

The Gemini adapter defaults to `gemini-3.8-flash`; `INKSENTRY_AI_MODEL` overrides the model. Gemini requests use a converted response schema that removes unsupported JSON Schema keywords, while OpenAI retains its strict-schema request path.

No improvement with a live AI provider has been measured. Concurrency and latency work, plain-text “not applicable” handling, and a fresh held-out evaluation set are still outstanding. The benchmark comparison above measures unchanged behavior with AI off; it is not evidence of live-provider accuracy.
