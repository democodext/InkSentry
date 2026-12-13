"""Structured evaluation metrics for inkSentry Phase 6+ benchmarks.

Implements Precision, Recall, False Positive Rate (FPR), False Negative Rate (FNR),
Verification Coverage, and per-category breakdowns aligned with EVALUATION_PROCEDURE.md.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any

FLAGGED_STATUSES = frozenset({"HIGH RISK / SUSPICIOUS", "KNOWN MALICIOUS"})


def _safe_div(num: float, den: float) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def compute_structured_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute binary & multi-tier evaluation metrics over labeled benchmark rows.

    Conventions:
    - Positive class: true_label == "scam" (or malicious/suspicious_or_scam).
    - Negative class: true_label == "legitimate".
    - Flagged (predicted positive): verdict in {"HIGH RISK / SUSPICIOUS", "KNOWN MALICIOUS"}.
    - Caution middle ground ("NEEDS VERIFICATION") and "UNABLE TO VERIFY" are tracked
      explicitly rather than hidden; FNR counts missed scams returning "NO KNOWN THREAT DETECTED"
      while strict recall measures scams caught at High Risk / Known Malicious.
    """
    scams = [r for r in rows if r["true_label"] == "scam"]
    legit = [r for r in rows if r["true_label"] == "legitimate"]

    tp = sum(1 for r in scams if r["verdict"] in FLAGGED_STATUSES)
    scam_needs_verif = sum(1 for r in scams if r["verdict"] == "NEEDS VERIFICATION")
    scam_unable = sum(
        1
        for r in scams
        if r["verdict"] == "UNABLE TO VERIFY" or str(r["verdict"]).startswith("VALIDATION_ERROR")
    )
    fn_no_threat = sum(1 for r in scams if r["verdict"] == "NO KNOWN THREAT DETECTED")
    fn_total_unflagged = len(scams) - tp

    fp = sum(1 for r in legit if r["verdict"] in FLAGGED_STATUSES)
    legit_needs_verif = sum(1 for r in legit if r["verdict"] == "NEEDS VERIFICATION")
    legit_unable = sum(1 for r in legit if r["verdict"] == "UNABLE TO VERIFY")
    tn_no_threat = sum(1 for r in legit if r["verdict"] == "NO KNOWN THREAT DETECTED")
    tn_non_flagged = len(legit) - fp

    coverage_vals = [
        float(r["coverage_ratio"])
        for r in rows
        if r.get("coverage_ratio") is not None and str(r.get("coverage_ratio")) != ""
    ]
    mean_coverage = round(sum(coverage_vals) / len(coverage_vals), 4) if coverage_vals else None

    total = len(rows)
    unable_total = sum(1 for r in rows if r["verdict"] == "UNABLE TO VERIFY")

    return {
        "total": total,
        "scams_total": len(scams),
        "legit_total": len(legit),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives_clean": tn_no_threat,
        "true_negatives_non_flagged": tn_non_flagged,
        "false_negatives_missed_clean": fn_no_threat,
        "false_negatives_total_unflagged": fn_total_unflagged,
        "scams_needs_verification": scam_needs_verif,
        "scams_unable_or_error": scam_unable,
        "legit_needs_verification": legit_needs_verif,
        "legit_unable_to_verify": legit_unable,
        # Core binary / safety ratios
        "precision": _safe_div(tp, tp + fp),
        "recall_strict": _safe_div(tp, len(scams)),
        "recall_including_caution": _safe_div(tp + scam_needs_verif, len(scams)),
        "false_positive_rate": _safe_div(fp, len(legit)),
        "false_negative_rate_missed_clean": _safe_div(fn_no_threat, len(scams)),
        "false_negative_rate_strict": _safe_div(fn_total_unflagged, len(scams)),
        "unverifiable_rate": _safe_div(unable_total, total),
        "mean_check_coverage": mean_coverage,
        "verdict_distribution_scams": dict(Counter(r["verdict"] for r in scams)),
        "verdict_distribution_legit": dict(Counter(r["verdict"] for r in legit)),
    }


def compute_category_breakdown(
    rows: list[dict[str, Any]],
    key: str,
) -> dict[str, dict[str, Any]]:
    """Compute compute_structured_metrics partitioned by a grouping key (e.g. input_type or split)."""
    values = list(dict.fromkeys(str(r[key]) for r in rows))
    return {
        val: compute_structured_metrics([r for r in rows if str(r[key]) == val])
        for val in values
    }
