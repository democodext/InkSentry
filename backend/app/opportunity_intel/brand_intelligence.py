"""Dynamic Brand & Identity Intelligence Engine (Phase 8).

Replaces reliance on a small static brand allowlist with:
1. Unicode NFKD + script homoglyph + multi-character ligature + dual leet-speak skeleton folding.
2. Damerau-Levenshtein edit-distance analysis (transpositions, insertions, deletions, substitutions).
3. Dynamic brand target extraction from claimed company, website, sender, and ATS context.
4. Deceptive subdomain and ATS-slug alignment checks.
5. Interior leet-speak + hiring/KYC lure correlation (e.g., nvid1a-careers, ph0nepe-kyc)
   while strictly preventing similarity-alone HIGH RISK false alarms on unrelated names.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
import unicodedata
from urllib.parse import urlsplit

from app.schemas.common import CheckCoverageStatus, EvidenceStrength, Severity, SourceType
from app.schemas.responses import FindingDTO

RECOGNIZED_ATS_DOMAINS = frozenset(
    {
        "greenhouse.io",
        "boards.greenhouse.io",
        "lever.co",
        "jobs.lever.co",
        "myworkdayjobs.com",
        "ashbyhq.com",
        "jobs.ashbyhq.com",
        "smartrecruiters.com",
        "icims.com",
        "workable.com",
        "bamboohr.com",
        "internshala.com",
        "naukri.com",
        "linkedin.com",
    }
)

ECOSYSTEM_BRAND_DOMAINS: dict[str, frozenset[str]] = {
    "google": frozenset({"google.com", "google.co.in", "google.co.uk", "withgoogle.com", "careers.google.com"}),
    "microsoft": frozenset({"microsoft.com", "live.com", "outlook.com", "office.com", "careers.microsoft.com"}),
    "amazon": frozenset({"amazon.com", "amazon.in", "amazon.co.uk", "amazon.jobs"}),
    "linkedin": frozenset({"linkedin.com", "lnkd.in"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "paypal": frozenset({"paypal.com"}),
    "github": frozenset({"github.com", "github.io"}),
    "meta": frozenset({"meta.com", "facebook.com", "metacareers.com"}),
    "nvidia": frozenset({"nvidia.com"}),
    "openai": frozenset({"openai.com"}),
    "anthropic": frozenset({"anthropic.com"}),
    "stripe": frozenset({"stripe.com"}),
    "phonepe": frozenset({"phonepe.com"}),
    "paytm": frozenset({"paytm.com"}),
    "swiggy": frozenset({"swiggy.com"}),
    "zomato": frozenset({"zomato.com"}),
    "infosys": frozenset({"infosys.com"}),
    "wipro": frozenset({"wipro.com"}),
    "tcs": frozenset({"tcs.com"}),
    "hcltech": frozenset({"hcltech.com", "hcl.com"}),
    "cognizant": frozenset({"cognizant.com"}),
    "accenture": frozenset({"accenture.com"}),
    "capgemini": frozenset({"capgemini.com"}),
    "flipkart": frozenset({"flipkart.com"}),
    "razorpay": frozenset({"razorpay.com"}),
    "zoho": frozenset({"zoho.com", "zoho.in"}),
    "adobe": frozenset({"adobe.com"}),
    "deloitte": frozenset({"deloitte.com", "deloitte.co.uk"}),
    "goldmansachs": frozenset({"goldmansachs.com", "gs.com"}),
    "jpmorgan": frozenset({"jpmorgan.com", "jpmorganchase.com"}),
    "salesforce": frozenset({"salesforce.com"}),
    "oracle": frozenset({"oracle.com"}),
    "atlassian": frozenset({"atlassian.com"}),
    "ibm": frozenset({"ibm.com"}),
    "sap": frozenset({"sap.com"}),
    "uber": frozenset({"uber.com"}),
    "internshala": frozenset({"internshala.com"}),
    "naukri": frozenset({"naukri.com"}),
    "indeed": frozenset({"indeed.com"}),
    "glassdoor": frozenset({"glassdoor.com"}),
    "netflix": frozenset({"netflix.com"}),
    "greenhouse": frozenset({"greenhouse.io", "boards.greenhouse.io"}),
    "workday": frozenset({"workday.com", "myworkdayjobs.com"}),
    "lever": frozenset({"lever.co", "jobs.lever.co"}),
}

LURE_TOKENS = frozenset(
    {
        "login",
        "signin",
        "verify",
        "secure",
        "account",
        "intern",
        "internship",
        "offer",
        "hr",
        "career",
        "careers",
        "onboarding",
        "portal",
        "update",
        "apply",
        "stipend",
        "job",
        "jobs",
        "recruiter",
        "kyc",
        "partner",
        "payroll",
        "auth",
        "support",
        "hiring",
    }
)

_CORPORATE_STOPWORDS = frozenset(
    {
        "inc",
        "llc",
        "ltd",
        "limited",
        "pvt",
        "private",
        "corp",
        "corporation",
        "company",
        "group",
        "global",
        "solutions",
        "technologies",
        "technology",
        "systems",
        "services",
        "consulting",
        "software",
        "labs",
        "studio",
        "digital",
        "india",
        "usa",
        "mail",
        "email",
        "gmail",
        "outlook",
        "yahoo",
        "proton",
        "example",
        "test",
    }
)

_CONFUSABLE_CHAR_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
        # Cyrillic homoglyphs
        "\u0430": "a",  # а
        "\u0432": "b",  # в
        "\u0435": "e",  # е
        "\u0437": "e",  # з
        "\u0456": "i",  # і
        "\u0457": "i",  # ї
        "\u0458": "j",  # ј
        "\u043a": "k",  # к
        "\u043c": "m",  # м
        "\u043d": "h",  # н
        "\u043e": "o",  # о
        "\u0440": "p",  # р
        "\u0441": "c",  # с
        "\u0442": "t",  # т
        "\u0443": "y",  # у
        "\u0445": "x",  # х
        "\u0455": "s",  # ѕ
        "\u04cf": "l",  # ӏ
        # Greek homoglyphs
        "\u03b1": "a",  # α
        "\u03b2": "b",  # β
        "\u03b5": "e",  # ε
        "\u03b9": "i",  # ι
        "\u03ba": "k",  # κ
        "\u03bd": "v",  # ν
        "\u03bf": "o",  # ο
        "\u03c1": "p",  # ρ
        "\u03c4": "t",  # τ
        "\u03c5": "u",  # υ
        "\u03c7": "x",  # χ
        # Latin extended lookalikes
        "\u0131": "i",  # ı
        "\u0142": "l",  # ł
        "\u00f8": "o",  # ø
    }
)

# Matches obfuscated digits intentionally embedded inside a >=5-char alphabetic token
# (e.g. nvid1a, ph0nepe, str1pe, sw1ggy, g00gle), excluding trailing version tags (web3, oauth2)
_INTERIOR_LEET_TOKEN_RE = re.compile(r"^(?=.{5,}$)[a-z]+[0134578]{1,2}[a-z]+$")


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute Damerau-Levenshtein edit distance (includes adjacent transpositions)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, d[i - 2][j - 2] + 1)
            d[i][j] = best
    return d[la][lb]


def strip_diacritics(value: str) -> str:
    nfkd = unicodedata.normalize("NFKD", value)
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch))


def compute_confusable_skeletons(token: str) -> tuple[str, ...]:
    """Return canonical visual skeletons handling Unicode confusables, ligatures, and dual '1' -> ('l','i')."""
    base = strip_diacritics(token.lower())
    folded_l = base.translate(_CONFUSABLE_CHAR_MAP).replace("rn", "m").replace("vv", "w").replace("cl", "d")
    folded_i = base.replace("1", "i").translate(_CONFUSABLE_CHAR_MAP).replace("rn", "m").replace("vv", "w").replace("cl", "d")
    if folded_i == folded_l:
        return (folded_l,)
    return (folded_l, folded_i)


def normalize_confusables(token: str) -> str:
    """Primary canonical skeleton string."""
    return compute_confusable_skeletons(token)[0]


def detect_label_scripts(label: str) -> set[str]:
    scripts: set[str] = set()
    for ch in label:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if name:
            scripts.add(name.split(" ", 1)[0])
    return scripts


def extract_dynamic_brand_slugs(
    *,
    claimed_company: str | None = None,
    claimed_domain: str | None = None,
    official_website: str | None = None,
) -> dict[str, frozenset[str]]:
    """Build dynamic brand-to-expected-domain mappings from claimed entity context.

    A domain is only paired as an expected domain for a dynamic company slug when the
    domain root matches the clean claimed company slug (no leet/lure impersonation)
    and never overrides verified ecosystem brands.
    """
    candidate_domains: set[str] = set()
    for raw_dom in (claimed_domain, official_website):
        if not raw_dom:
            continue
        if "://" in raw_dom:
            try:
                host = (urlsplit(raw_dom).hostname or "").lower().strip(".")
            except ValueError:
                host = ""
        else:
            host = raw_dom.lower().strip(".")
        if host:
            candidate_domains.add(host)

    if not claimed_company and not candidate_domains:
        return {}

    slugs: set[str] = set()
    if claimed_company:
        words = [
            re.sub(r"[^a-z0-9]", "", w.lower())
            for w in re.split(r"[\s._/&,-]+", claimed_company)
            if w
        ]
        core_words = [w for w in words if len(w) >= 3 and w not in _CORPORATE_STOPWORDS]
        if core_words:
            joined = "".join(core_words)
            if len(joined) >= 4:
                slugs.add(joined)
            if len(core_words[0]) >= 4:
                slugs.add(core_words[0])
        elif words and len("".join(words)) >= 4:
            slugs.add("".join(words))
    elif official_website:
        for dom in candidate_domains:
            root_label = dom.split(".", 1)[0]
            if len(root_label) >= 4 and root_label not in _CORPORATE_STOPWORDS and not _INTERIOR_LEET_TOKEN_RE.match(root_label):
                slugs.add(root_label)

    # Filter out generic platform names and ecosystem brands (ecosystem brands already have verified official_domains)
    slugs -= {"linkedin", "internshala", "naukri", "indeed", "glassdoor", "gmail", "outlook"}
    slugs = {s for s in slugs if s not in ECOSYSTEM_BRAND_DOMAINS}
    if not slugs:
        return {}

    matched_expected: set[str] = set()
    for dom in candidate_domains:
        root_label = dom.split(".", 1)[0]
        if root_label in slugs and not _INTERIOR_LEET_TOKEN_RE.match(root_label):
            matched_expected.add(dom)

    frozen_domains = frozenset(matched_expected)
    return {s: frozen_domains for s in slugs}


@dataclass(frozen=True, slots=True)
class BrandMatchAssessment:
    """Result of dynamic brand & destination impersonation inspection."""

    findings: list[FindingDTO] = field(default_factory=list)
    matched_brand: str | None = None
    impersonation_type: str | None = None
    ats_relationship: str | None = None


class DynamicBrandIntelligenceEngine:
    """Inspects hostnames, subdomains, sender domains, and ATS URLs for brand impersonation."""

    def analyze_domain(
        self,
        *,
        ascii_host: str,
        unicode_host: str,
        registrable_domain: str,
        dynamic_brands: dict[str, frozenset[str]] | None = None,
        context_is_hiring: bool = False,
        now: datetime | None = None,
    ) -> BrandMatchAssessment:
        """Analyze one hostname against ecosystem + dynamically established brands."""
        checked_at = now or datetime.now(timezone.utc)
        combined_catalog: dict[str, frozenset[str]] = dict(ECOSYSTEM_BRAND_DOMAINS)
        if dynamic_brands:
            for k, doms in dynamic_brands.items():
                existing = combined_catalog.get(k, frozenset())
                combined_catalog[k] = existing | doms

        reg_label = registrable_domain.split(".", 1)[0]
        reg_subtokens = [t for t in reg_label.split("-") if t]
        host_raw_tokens = [t for t in re.split(r"[.-]", ascii_host.lower()) if t]
        unicode_tokens = [t for t in re.split(r"[.-]", unicode_host.lower()) if t]

        has_lure_in_host = any(tok in LURE_TOKENS for tok in host_raw_tokens)
        has_hiring_context = has_lure_in_host or context_is_hiring

        # Compute dual skeletons per token
        token_skeleton_pairs: list[tuple[str, tuple[str, ...]]] = [
            (raw_tok, compute_confusable_skeletons(uni_tok))
            for raw_tok, uni_tok in zip(host_raw_tokens, unicode_tokens)
        ]
        # Subdomain tokens strictly left of registrable domain
        reg_prefix_len = len(ascii_host.split(".")) - len(registrable_domain.split("."))
        subdomain_labels = ascii_host.lower().split(".")[: max(0, reg_prefix_len)]
        subdomain_tokens = [t for lbl in subdomain_labels for t in lbl.split("-") if t]

        limitations = [
            "Brand impersonation analysis assesses lexical/confusable similarity and declared targets; domain similarity alone never verifies ownership."
        ]

        # 1. Exact official domain bypass (check dynamic claimed company domain BEFORE ecosystem catalog)
        if dynamic_brands:
            for brand, official_domains in dynamic_brands.items():
                if registrable_domain in official_domains or ascii_host in official_domains:
                    return BrandMatchAssessment(matched_brand=brand, impersonation_type="official_match")
        for brand, official_domains in combined_catalog.items():
            if registrable_domain in official_domains or ascii_host in official_domains:
                return BrandMatchAssessment(matched_brand=brand, impersonation_type="official_match")

        # 2. Deceptive Subdomain Spoofing (e.g. acmecorp.careers.evil-host.example or myworkdayjobs.onboarding-check.example)
        if subdomain_tokens and not any(
            registrable_domain == ats or registrable_domain.endswith(f".{ats}")
            for ats in RECOGNIZED_ATS_DOMAINS
        ):
            for brand, official_domains in combined_catalog.items():
                if len(brand) < 4:
                    continue
                target_labels = {brand} | {
                    dom.rsplit(".", 2)[-2] if dom.count(".") >= 2 else dom.split(".", 1)[0]
                    for dom in official_domains
                }
                target_labels = {
                    lbl
                    for lbl in target_labels
                    if len(lbl) >= 5 and lbl not in LURE_TOKENS and lbl not in _CORPORATE_STOPWORDS
                }
                sub_match = any(
                    tgt in compute_confusable_skeletons(st)
                    or (len(tgt) >= 6 and any(damerau_levenshtein(sk, tgt) == 1 for sk in compute_confusable_skeletons(st)))
                    for st in subdomain_tokens
                    for tgt in target_labels
                )
                if sub_match:
                    is_strong = has_hiring_context or (dynamic_brands is not None and brand in dynamic_brands)
                    return BrandMatchAssessment(
                        matched_brand=brand,
                        impersonation_type="deceptive_subdomain",
                        findings=[
                            FindingDTO(
                                signal_code="RULE_DECEPTIVE_SUBDOMAIN_BRAND",
                                title="Deceptive Brand Subdomain on Unrelated Domain",
                                description=(
                                    f"Hostname '{unicode_host}' places '{brand}' inside a subdomain of unrelated registrable domain '{registrable_domain}'."
                                ),
                                severity=Severity.HIGH if is_strong else Severity.MEDIUM,
                                evidence_strength=EvidenceStrength.STRONG if is_strong else EvidenceStrength.MODERATE,
                                source_type=SourceType.DETERMINISTIC_RULE,
                                source_reference=f"Rule:SUBDOMAIN_{brand.upper()}",
                                observed_at=checked_at,
                                checked_at=checked_at,
                                method="dynamic_brand_intelligence",
                                verification_method="subdomain_brand_spoof_check",
                                confidence="high" if is_strong else "medium",
                                limitations=limitations,
                                correlation_group="domain_impersonation",
                            )
                        ],
                    )

        # 3. Brand match via confusable / homoglyph / obfuscation or Damerau-Levenshtein edit distance
        for brand, official_domains in combined_catalog.items():
            if official_domains and registrable_domain in official_domains:
                continue
            is_dynamic_claimed_brand = bool(dynamic_brands and brand in dynamic_brands)

            # 3a. Exact skeleton match across tokens
            matched_skel = False
            raw_obfuscated = False
            for raw_tok, skels in token_skeleton_pairs:
                if brand in skels:
                    matched_skel = True
                    if raw_tok != brand or any(ord(c) > 127 for c in unicode_host):
                        raw_obfuscated = True
                    break

            if matched_skel:
                reg_skels = compute_confusable_skeletons(reg_label)
                if raw_obfuscated or brand in reg_skels or has_hiring_context or is_dynamic_claimed_brand:
                    # Exact ASCII brand token in unrelated domain without lure/obfuscation/claimed mismatch -> cautious MODERATE unless lured/obfuscated
                    is_strong = raw_obfuscated or (brand in reg_skels) or has_hiring_context or is_dynamic_claimed_brand
                    return BrandMatchAssessment(
                        matched_brand=brand,
                        impersonation_type="confusable_or_brand_lure",
                        findings=[
                            FindingDTO(
                                signal_code="RULE_LOOKALIKE_BRAND_DOMAIN",
                                title="Potential Brand Lookalike or Impersonation Domain",
                                description=(
                                    f"Domain '{unicode_host}' appears to mimic or leverage '{brand}' "
                                    f"on unverified domain '{registrable_domain}'."
                                ),
                                severity=Severity.HIGH if is_strong else Severity.MEDIUM,
                                evidence_strength=EvidenceStrength.STRONG if is_strong else EvidenceStrength.MODERATE,
                                source_type=SourceType.DETERMINISTIC_RULE,
                                source_reference=f"Rule:LOOKALIKE_{brand.upper()}",
                                observed_at=checked_at,
                                checked_at=checked_at,
                                method="dynamic_brand_intelligence",
                                verification_method="confusable_skeleton_matching",
                                confidence="high" if is_strong else "medium",
                                limitations=limitations,
                                correlation_group="domain_impersonation",
                            )
                        ],
                    )

            # 3b. Damerau-Levenshtein edit distance on domain tokens / registrable tokens
            for raw_tok, skels in token_skeleton_pairs:
                if len(brand) < 5 or raw_tok in LURE_TOKENS:
                    continue
                for sk in skels:
                    dist = damerau_levenshtein(sk, brand)
                    max_dist = 2 if (len(brand) >= 8 and (has_hiring_context or is_dynamic_claimed_brand)) else 1
                    if 1 <= dist <= max_dist and abs(len(sk) - len(brand)) <= 2:
                        # Crucial safeguard: domain similarity ALONE without obfuscation/lure/claimed contradiction
                        # must NEVER emit automatic HIGH RISK / STRONG!
                        corroborated = (
                            raw_tok != sk
                            or has_hiring_context
                            or is_dynamic_claimed_brand
                        )
                        return BrandMatchAssessment(
                            matched_brand=brand,
                            impersonation_type="typosquat_edit_distance",
                            findings=[
                                FindingDTO(
                                    signal_code="RULE_LOOKALIKE_TYPOSQUAT",
                                    title="Potential Typosquatting Domain",
                                    description=(
                                        f"Hostname token '{raw_tok}' in '{ascii_host}' differs by {dist} character(s) from '{brand}'."
                                    ),
                                    severity=Severity.HIGH if corroborated else Severity.MEDIUM,
                                    evidence_strength=(
                                        EvidenceStrength.STRONG if corroborated else EvidenceStrength.MODERATE
                                    ),
                                    source_type=SourceType.DETERMINISTIC_RULE,
                                    source_reference=f"Rule:TYPOSQUAT_{brand.upper()}",
                                    observed_at=checked_at,
                                    checked_at=checked_at,
                                    method="dynamic_brand_intelligence",
                                    verification_method="damerau_levenshtein_similarity",
                                    confidence="high" if corroborated else "medium",
                                    limitations=limitations,
                                    correlation_group="domain_impersonation",
                                )
                            ],
                        )

        # 4. Dynamic Unseen-Brand Fallback: Interior Leet Substitution + Hiring/KYC Lure
        # Catches obfuscated impersonation of brands not even present in any lexicon (e.g. brand1fy-careers)
        if has_lure_in_host:
            for tok in reg_subtokens:
                if _INTERIOR_LEET_TOKEN_RE.match(tok):
                    return BrandMatchAssessment(
                        matched_brand=normalize_confusables(tok),
                        impersonation_type="obfuscated_leet_plus_lure",
                        findings=[
                            FindingDTO(
                                signal_code="RULE_LOOKALIKE_BRAND_DOMAIN",
                                title="Obfuscated Lookalike Brand Token With Hiring or Account Lure",
                                description=(
                                    f"Domain '{ascii_host}' embeds digit substitutions inside token '{tok}' alongside "
                                    "account/hiring lure terms, strongly consistent with brand impersonation."
                                ),
                                severity=Severity.HIGH,
                                evidence_strength=EvidenceStrength.STRONG,
                                source_type=SourceType.DETERMINISTIC_RULE,
                                source_reference="Rule:OBFUSCATED_LURE_01",
                                observed_at=checked_at,
                                checked_at=checked_at,
                                method="dynamic_brand_intelligence",
                                verification_method="interior_leet_lure_correlation",
                                confidence="high",
                                limitations=limitations,
                                correlation_group="domain_impersonation",
                            )
                        ],
                    )

        return BrandMatchAssessment()

    def evaluate_ats_relationship(
        self,
        *,
        app_url: str,
        claimed_company: str | None,
        claimed_domain: str | None,
    ) -> tuple[str, str]:
        """Evaluate whether a third-party ATS URL aligns with or contradicts claimed_company.

        Returns (relationship_status, detail_message) where relationship_status is one of:
        'official_domain' | 'aligned_ats' | 'external_ats_unverified' | 'mismatched_ats_slug' | 'external_unknown'
        """
        try:
            parsed = urlsplit(app_url)
            host = (parsed.hostname or "").lower().rstrip(".")
        except ValueError:
            return "external_unknown", "Malformed application URL."

        if not host:
            return "external_unknown", "Application URL lacked a valid host."

        if claimed_domain and (host == claimed_domain or host.endswith(f".{claimed_domain}")):
            return "official_domain", f"Destination '{host}' matches claimed corporate domain '{claimed_domain}'."

        is_ats = any(host == ats or host.endswith(f".{ats}") for ats in RECOGNIZED_ATS_DOMAINS)
        if not is_ats:
            return "external_unknown", f"Destination '{host}' is external to official domain and recognized ATS portals."

        if not claimed_company:
            return "aligned_ats", f"Destination uses recognized recruitment platform '{host}'."

        slug_candidates = set(
            extract_dynamic_brand_slugs(claimed_company=claimed_company, claimed_domain=claimed_domain).keys()
        )
        path_and_sub = f"{host} {parsed.path}".lower()
        norm_target = re.sub(r"[^a-z0-9]", "", path_and_sub)

        if any(slug in norm_target for slug in slug_candidates if len(slug) >= 4):
            return "aligned_ats", f"Recognized ATS '{host}' slug aligns with claimed organization '{claimed_company}'."

        # Check explicit path org slug on greenhouse/lever/ashby (e.g. boards.greenhouse.io/otherco/...)
        path_segs = [seg.lower() for seg in parsed.path.split("/") if seg]
        if host in {"boards.greenhouse.io", "jobs.lever.co", "jobs.ashbyhq.com"} and path_segs:
            org_seg = re.sub(r"[^a-z0-9]", "", path_segs[0])
            if org_seg and org_seg not in {"jobs", "apply", "job", "careers", "en", "us"}:
                return (
                    "mismatched_ats_slug",
                    f"ATS portal slug '/{path_segs[0]}' on '{host}' differs from claimed company '{claimed_company}'.",
                )

        return (
            "external_ats_unverified",
            f"Destination uses recognized recruitment platform '{host}', but company ownership on the ATS cannot be verified automatically.",
        )
