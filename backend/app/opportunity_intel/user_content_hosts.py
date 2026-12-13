"""Rules for identifying user-controlled pages hosted on shared platforms."""

from urllib.parse import urlsplit

DEFAULT_USER_CONTENT_HOSTING_RULES = (
    "sites.google.com",
    "docs.google.com/forms",
    "forms.gle",
    "drive.google.com",
    "*.github.io",
    "*.blogspot.com",
    "*.wixsite.com",
    "*.weebly.com",
    "*.notion.site",
    "linktr.ee",
    "wa.me",
    "t.me",
)


def is_user_content_hosting_url(url: str, rules: tuple[str, ...]) -> bool:
    """Return whether a URL points to a configured user-controlled hosting surface."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if not parsed.hostname:
        return False

    host = parsed.hostname.lower().rstrip(".")
    path = parsed.path.lower()
    for rule in rules:
        rule_host, separator, rule_path = rule.lower().strip().partition("/")
        if separator:
            path_prefix = f"/{rule_path}"
            if path != path_prefix and not path.startswith(f"{path_prefix}/"):
                continue
        if rule_host.startswith("*."):
            suffix = rule_host[2:]
            if host == suffix or host.endswith(f".{suffix}"):
                return True
        elif host == rule_host:
            return True
    return False
