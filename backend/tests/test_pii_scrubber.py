"""Tests for privacy-conscious PII and sensitive credential redaction."""

from app.security.pii_scrubber import PIIScrubber


def test_redacts_emails_phones_otps_and_secrets() -> None:
    scrubber = PIIScrubber()
    sample = (
        "Hello, contact hr-desk@fake-intern.example or call +91 98765 43210. "
        "Your OTP is 482910. Password: SuperSecret123! "
        "Authorization: Bearer abcdef1234567890xyz "
        "JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig12345 "
        "SSN 123-45-6789 and Aadhaar 1234 5678 9012."
    )

    result = scrubber.scrub(sample)

    assert "hr-desk@fake-intern.example" not in result.scrubbed_text
    assert "+91 98765 43210" not in result.scrubbed_text
    assert "482910" not in result.scrubbed_text
    assert "SuperSecret123!" not in result.scrubbed_text
    assert "abcdef1234567890xyz" not in result.scrubbed_text
    assert "eyJhbGciOiJIUzI1NiJ9" not in result.scrubbed_text
    assert "123-45-6789" not in result.scrubbed_text
    assert "1234 5678 9012" not in result.scrubbed_text

    assert "[REDACTED_EMAIL]" in result.scrubbed_text
    assert "[REDACTED_PHONE]" in result.scrubbed_text
    assert "[REDACTED_OTP]" in result.scrubbed_text
    assert "[REDACTED_SECRET]" in result.scrubbed_text
    assert "[REDACTED_TOKEN]" in result.scrubbed_text
    assert "[REDACTED_ID]" in result.scrubbed_text
    assert result.total_redactions >= 7


def test_preserves_non_pii_opportunity_details() -> None:
    scrubber = PIIScrubber()
    sample = "Acme Corp offers a Software Engineering Internship with Rs 25,000 monthly stipend."
    result = scrubber.scrub(sample)
    assert result.scrubbed_text == sample
    assert result.total_redactions == 0
