"""Per-claim validation for untrusted structured AI responses."""

from __future__ import annotations

import logging

from pydantic import ValidationError

from app.schemas.ai_contracts import AIClaim, MAX_AI_CLAIMS

_logger = logging.getLogger("inksentry.ai.claim_validation")


def validate_ai_claims(raw_claims: list[object]) -> tuple[list[AIClaim], int]:
    valid_claims: list[AIClaim] = []
    error_types: set[str] = set()
    dropped_count = 0

    for raw_claim in raw_claims:
        try:
            valid_claims.append(AIClaim.model_validate(raw_claim))
        except ValidationError as exc:
            dropped_count += 1
            for issue in exc.errors(
                include_url=False,
                include_context=False,
                include_input=False,
            ):
                error_type = issue.get("type")
                if (
                    isinstance(error_type, str)
                    and error_type.isascii()
                    and error_type.replace("_", "").isalnum()
                ):
                    error_types.add(error_type)

    if len(valid_claims) > MAX_AI_CLAIMS:
        dropped_count += len(valid_claims) - MAX_AI_CLAIMS
        valid_claims = valid_claims[:MAX_AI_CLAIMS]
        error_types.add("claim_limit")

    if dropped_count:
        _logger.warning(
            "ai_claims_dropped count=%d error_types=%s",
            dropped_count,
            ",".join(sorted(error_types)) or "none",
        )

    return valid_claims, dropped_count
