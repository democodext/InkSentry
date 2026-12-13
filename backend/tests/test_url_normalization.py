"""Tests for UrlNormalizationService: canonicalization, IDN, lookalikes, and structures."""

from app.services.url_normalization import UrlNormalizationService


def test_normalizes_valid_urls_without_altering_destination() -> None:
    svc = UrlNormalizationService()
    res = svc.normalize("HTTPS://Careers.Example.COM:443/Jobs/Apply?Role=Intern&Ref=123#section")

    assert res.is_valid is True
    assert res.ascii_host == "careers.example.com"
    assert res.registrable_domain == "example.com"
    # Preserves path casing and query string, removes fragment and default port 443
    assert res.normalized_url == "https://careers.example.com/Jobs/Apply?Role=Intern&Ref=123"
    assert res.findings == []


def test_refangs_obfuscated_urls_safely_without_touching_query_params() -> None:
    svc = UrlNormalizationService()
    res = svc.normalize("hxxps://portal[.]example[.]co[.]uk/apply?next=a[.]b")

    assert res.is_valid is True
    assert res.normalized_url == "https://portal.example.co.uk/apply?next=a[.]b"
    assert res.registrable_domain == "example.co.uk"


def test_rejects_malformed_and_unsupported_schemes() -> None:
    svc = UrlNormalizationService()

    empty = svc.normalize("   ")
    assert empty.is_valid is False
    assert empty.findings == []

    no_scheme = svc.normalize("not-a-valid-url")
    assert no_scheme.is_valid is False

    js_url = svc.normalize("javascript:alert(1)")
    assert js_url.is_valid is False
    assert any(f.signal_code == "RULE_UNSUPPORTED_OR_DANGEROUS_SCHEME" for f in js_url.findings)

    creds_url = svc.normalize("https://google.com@evil.example/login")
    assert creds_url.is_valid is False
    assert any(f.signal_code == "RULE_EMBEDDED_URL_CREDENTIALS" for f in creds_url.findings)


def test_detects_idn_punycode_and_mixed_script_homographs() -> None:
    svc = UrlNormalizationService()

    # Pure Punycode domain (German umlaut) -> Moderate IDN Punycode notice
    puny = svc.normalize("https://xn--mnchen-3ya.de/careers")
    assert puny.is_valid is True
    assert puny.is_idn_punycode is True
    assert any(f.signal_code == "RULE_IDN_PUNYCODE_DOMAIN" for f in puny.findings)

    # Mixed Cyrillic + Latin homograph ("аmazon.com" with Cyrillic а) -> Strong homograph finding
    homograph = svc.normalize("https://\u0430mazon.com/internships")
    assert homograph.is_valid is True
    assert homograph.is_idn_punycode is True
    codes = {f.signal_code for f in homograph.findings}
    assert "RULE_IDN_HOMOGRAPH_MIXED_SCRIPT" in codes


def test_detects_lookalike_domains_and_avoids_official_false_positives() -> None:
    svc = UrlNormalizationService()

    leet = svc.normalize("https://amaz0n-intern-onboarding.example/verify")
    assert leet.is_valid is True
    assert any(f.signal_code == "RULE_LOOKALIKE_BRAND_DOMAIN" for f in leet.findings)

    typo = svc.normalize("https://microsft-jobs.example/login")
    assert typo.is_valid is True
    assert any(f.signal_code == "RULE_LOOKALIKE_TYPOSQUAT" for f in typo.findings)

    official = svc.normalize("https://amazon.jobs/en/teams/internships")
    assert official.is_valid is True
    assert official.findings == []


def test_detects_suspicious_structures_and_blocks_ssrf_targets() -> None:
    svc = UrlNormalizationService()

    shortener = svc.normalize("https://bit.ly/3internOffer")
    assert shortener.is_valid is True
    assert shortener.is_shortener is True
    assert any(f.signal_code == "RULE_URL_SHORTENER" for f in shortener.findings)

    nested = svc.normalize("https://a.b.c.d.evil.example:8443/login")
    codes = {f.signal_code for f in nested.findings}
    assert "RULE_EXCESSIVE_SUBDOMAINS" in codes
    assert "RULE_NON_STANDARD_PORT" in codes

    ssrf = svc.normalize("http://169.254.169.254/latest/meta-data/")
    assert ssrf.is_valid is False
    assert any(f.signal_code == "RULE_SSRF_INTERNAL_TARGET" for f in ssrf.findings)
