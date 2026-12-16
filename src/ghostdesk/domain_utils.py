"""Pure URL and domain normalization helpers shared by host and sandbox."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

COMMON_SECOND_LEVEL_SUFFIXES: frozenset[str] = frozenset(
    {
        "com.cn",
        "edu.cn",
        "gov.cn",
        "org.cn",
        "net.cn",
        "ac.cn",
        "co.uk",
        "ac.uk",
        "org.uk",
        "gov.uk",
        "com.hk",
        "edu.hk",
        "gov.hk",
        "com.tw",
        "edu.tw",
        "org.tw",
        "co.jp",
        "ne.jp",
        "or.jp",
        "ac.jp",
        "go.jp",
        "co.kr",
        "or.kr",
        "com.au",
        "edu.au",
        "com.sg",
        "edu.sg",
        "com.br",
        "co.in",
        "co.nz",
        "com.mx",
        "com.tr",
    }
)

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def normalize_site_url(raw: str | None) -> str:
    """Normalize a site URL string; bare hosts default to `https://`."""
    text = str(raw or "").strip()
    if not text:
        return ""
    candidate = text if _SCHEME_RE.match(text) else f"https://{text}"
    try:
        parsed = urlparse(candidate)
    except ValueError:
        return ""
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        return ""
    host = parsed.hostname
    if not host:
        return ""
    return parsed._replace(scheme=scheme).geturl()


def extract_host(url_or_host: str | None) -> str:
    """Extract lowercase hostname without port, brackets, or trailing dot."""
    text = str(url_or_host or "").strip()
    if not text:
        return ""
    if _SCHEME_RE.match(text):
        try:
            parsed = urlparse(text)
            host = parsed.hostname or ""
        except ValueError:
            host = ""
    else:
        # Handle bare host, `.example.com`, `example.com:8080`, `[::1]:8080`, or `example.com/path`
        cleaned = text.lstrip(".")
        if "/" in cleaned:
            cleaned = cleaned.split("/", 1)[0]
        if cleaned.startswith("["):
            try:
                host = urlparse(f"http://{cleaned}").hostname or ""
            except ValueError:
                host = ""
        elif ":" in cleaned and cleaned.count(":") == 1:
            host = cleaned.split(":", 1)[0]
        else:
            host = cleaned
    return host.strip().strip("[]").rstrip(".").lower()


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def extract_base_domain(url_or_host: str | None) -> str:
    """Return registrable base domain (e.g. `oc.sjtu.edu.cn` -> `sjtu.edu.cn`)."""
    host = extract_host(url_or_host)
    if not host:
        return ""
    if host == "localhost" or _is_ip_literal(host):
        return host
    labels = [part for part in host.split(".") if part]
    if len(labels) <= 2:
        return ".".join(labels)
    two_level = f"{labels[-2]}.{labels[-1]}"
    if two_level in COMMON_SECOND_LEVEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return two_level


def normalize_domains(
    domains: list[str] | tuple[str, ...] | str | None,
    *,
    fallback_site: str = "",
) -> list[str]:
    """Normalize a list/CSV of domain rules; fall back to `extract_base_domain(fallback_site)`."""
    if domains is None:
        raw_items: list[str] = []
    elif isinstance(domains, str):
        raw_items = [part.strip() for part in domains.split(",")]
    else:
        raw_items = [str(part).strip() for part in domains]

    cleaned: list[str] = []
    for item in raw_items:
        host = extract_host(item)
        if host and host not in cleaned:
            cleaned.append(host)

    if not cleaned and fallback_site:
        base = extract_base_domain(fallback_site)
        if base:
            cleaned.append(base)
    return cleaned


def domain_matches(target_domain: str | None, allowed_domains: list[str] | tuple[str, ...]) -> bool:
    """True when `target_domain` equals or is a subdomain of any entry in `allowed_domains`."""
    target = extract_host(target_domain)
    if not target:
        return False
    for rule_raw in allowed_domains:
        rule = extract_host(rule_raw)
        if not rule:
            continue
        if target == rule or target.endswith(f".{rule}"):
            return True
    return False
