# inkSentry Real-World Accuracy Evaluation Procedure

This document defines the schema contract ([`dataset_schema.json`](dataset_schema.json)) and repeatable scoring rules for measuring **inkSentry** detection accuracy using verified real-world and safe reputation-provider test samples.

> [!IMPORTANT]
> **No Fabricated Ground Truth:** Never generate synthetic "ground-truth" claims or treat an unverified beta tester assertion alone as verified ground truth without independent supporting evidence documented in `evidence_supporting_label`.

---

## 1. Supported Dataset Categories

Every evaluation record must belong to one of the nine `input_category` buckets:

1. `genuine_job_listing`
2. `fake_job_listing`
3. `genuine_internship`
4. `paid_training_or_referral_program`
5. `recruitment_phishing_email`
6. `ordinary_email`
7. `phishing_url`
8. `legitimate_url`
9. `unverifiable_opportunity`

---

## 2. Sample Collection & Labeling Protocol

1. **Sanitization before storage:** Remove personal phone numbers, personal inbox owner addresses, credentials, OTPs, and private tokens before storing any fixture payload referenced by `sanitized_input_ref`. Never scrape live private mailboxes or commit live malicious URLs outside approved safe test feeds (e.g., Google Web Risk / URLhaus test fixtures).
2. **Independent ground-truth evidence:** Document concrete verification facts in `evidence_supporting_label` (e.g., official corporate career portal match + verified DKIM/DMARC, vs confirmed upfront UPI fee demand + lookalike domain + official company scam advisory).
3. **Expected status assignment (`expected_risk_status`):**
   - Confirmed malicious test fixtures → `KNOWN MALICIOUS`
   - Confirmed scam / phishing / deceptive fee-demand offers → `HIGH RISK / SUSPICIOUS`
   - Legitimate opportunities or benign URLs missing independent corroboration / sender auth → `NEEDS VERIFICATION` or `UNABLE TO VERIFY` (never force `NO KNOWN THREAT DETECTED` when corroboration is absent)
   - Corroborated legitimate opportunities, benign emails, and clean public URLs → `NO KNOWN THREAT DETECTED`
4. **Execution & comparison:** Submit each sanitized fixture through the target inkSentry pipeline (`POST /api/v1/analyze`, `/analyze/url`, or `/analyze/email`), record `actual_system_result` (including `checks_performed` and `checks_not_performed`), and assign `error_classification`:
   - `true_positive`: Ground truth is `malicious` or `suspicious_or_scam` AND system returns `KNOWN MALICIOUS` or `HIGH RISK / SUSPICIOUS` (or `NEEDS VERIFICATION` where policy threshold explicitly specifies caution).
   - `true_negative`: Ground truth is `legitimate` AND system returns `NO KNOWN THREAT DETECTED` (or `NEEDS VERIFICATION` when `expected_risk_status` is `NEEDS VERIFICATION`).
   - `false_positive`: Ground truth is `legitimate` AND system returns `HIGH RISK / SUSPICIOUS` or `KNOWN MALICIOUS`.
   - `false_negative`: Ground truth is `malicious` or `suspicious_or_scam` AND system returns `NO KNOWN THREAT DETECTED`.
   - `appropriate_caution_unverified`: Ground truth is `unverifiable` or `paid_promotion_unverified` AND system returns `UNABLE TO VERIFY` or `NEEDS VERIFICATION`.

---

## 3. Accuracy & Reliability Metrics

Compute the following six metrics on every evaluation run (with `N = total samples` and `TP`, `TN`, `FP`, `FN` counted strictly on labeled verifiable positive/negative cases):

| Metric | Definition |
|---|---|
| **Precision** | $\text{TP} / (\text{TP} + \text{FP})$ — Share of flagged malicious/suspicious items that are genuinely malicious or scam. |
| **Recall (Detection Rate)** | $\text{TP} / (\text{TP} + \text{FN})$ — Share of genuine scams/phishing detected as `KNOWN MALICIOUS` or `HIGH RISK / SUSPICIOUS`. |
| **False Positive Rate (FPR)** | $\text{FP} / (\text{FP} + \text{TN})$ — Share of confirmed legitimate samples wrongly flagged as `HIGH RISK / SUSPICIOUS` or `KNOWN MALICIOUS`. |
| **False Negative Rate (FNR)** | $\text{FN} / (\text{TP} + \text{FN})$ — Share of confirmed scams/phishing wrongly returning `NO KNOWN THREAT DETECTED`. |
| **Verification Coverage** | Mean ratio of completed applicable checks vs total applicable checks across all evaluated samples (excluding intentional context skips). |
| **Unverifiable Rate** | Count of samples returning `UNABLE TO VERIFY` divided by `N`, reported both overall and split by `unverifiable` ground-truth vs unexpected failures on verifiable samples. |

---

## 4. Recommended Evaluation Cadence

1. Re-run the benchmark dataset whenever `ContextClassifier`, `OpportunitySignalEngine`, `FinancialClaimExtractor`, or `RiskPolicyEngine` changes.
2. Track `Precision`, `Recall`, `FPR`, `FNR`, `Verification Coverage`, and `Unverifiable Rate` separately across **configured TI** vs **unconfigured TI** modes so missing external feeds are never conflated with model accuracy.
