"""Contextual heuristics not tied to a specific brand."""

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from src.core.queue_manager import CertEvent
from src.engine.domain_parser import ParsedDomain
from src.engine.rules_brand import _is_legit_domain, load_brand_index

KEYWORDS_FILE = Path(__file__).resolve().parents[1] / "data" / "phishing_keywords.yaml"
CA_FILE = Path(__file__).resolve().parents[1] / "data" / "certificate_authorities.yaml"
CRITICAL_KEYWORD_SCORE = 15
SUSPICIOUS_KEYWORD_SCORE = 5
PATTERN_SCORE = 20
CRITICAL_IN_ROOT_SCORE = 20
ENVIRONMENT_LABEL_SCORE = -15
MAX_KEYWORD_SCORE = 40
MIN_SUBSTRING_LENGTH = 5

_LABEL_SEPARATORS = re.compile(r"[.\-_]")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_ENVIRONMENT_LABEL = re.compile(
    r"(?:^|-)(?:dev|test|staging|preview|uat|sandbox|pocs?|pr-\d+)(?:-|$)"
)


@dataclass(frozen=True, slots=True)
class KeywordIndex:
    """Lookup structures built from the phishing keyword referential."""

    entries: dict[str, tuple[str, int]]
    substring_pattern: re.Pattern | None
    token_keys: frozenset[str]
    critical_pattern: re.Pattern | None
    critical_token_keys: frozenset[str]


@dataclass(frozen=True, slots=True)
class IssuerTier:
    """Score and reason label shared by a group of certificate issuers."""

    score: int
    label: str


def _normalize(text: str) -> str:
    """Lowercase and drop non-alphanumeric characters."""
    return _NON_ALNUM.sub("", text.lower())


@lru_cache(maxsize=1)
def load_keyword_index() -> KeywordIndex:
    """Load the keyword referential once. Short keys only match whole labels.
    """
    with KEYWORDS_FILE.open(encoding="utf-8") as fh:
        document = yaml.safe_load(fh)

    entries: dict[str, tuple[str, int]] = {}
    keywords = document.get("keywords") or {}
    critical_keys = {
        key
        for words in (keywords.get("critical") or {}).values()
        for key in map(_normalize, words)
        if key
    }
    sections = (
        (keywords.get("suspicious"), SUSPICIOUS_KEYWORD_SCORE),
        (keywords.get("critical"), CRITICAL_KEYWORD_SCORE),
        (document.get("patterns"), PATTERN_SCORE),
    )
    for section, score in sections:
        for words in (section or {}).values():
            for word in words:
                key = _normalize(word)
                if not key:
                    continue
                current = entries.get(key)
                if current is None or score > current[1]:
                    entries[key] = (word.lower(), score)

    long_keys = sorted(
        (k for k in entries if len(k) >= MIN_SUBSTRING_LENGTH), key=len, reverse=True
    )
    pattern = re.compile("|".join(map(re.escape, long_keys))) if long_keys else None
    short_keys = frozenset(k for k in entries if len(k) < MIN_SUBSTRING_LENGTH)
    critical_long = [k for k in long_keys if k in critical_keys]
    critical_pattern = (
        re.compile("|".join(map(re.escape, critical_long))) if critical_long else None
    )
    critical_short = frozenset(k for k in short_keys if k in critical_keys)
    return KeywordIndex(entries, pattern, short_keys, critical_pattern, critical_short)


def check_keywords(parsed: ParsedDomain, event: CertEvent) -> tuple[int, str]:
    """Spot phishing keywords in the subdomain and root of the FQDN.
    """
    if _is_legit_domain(parsed.fqdn.lower(), load_brand_index().legit_domains):
        return 0, ""

    text = ".".join(part for part in (parsed.subdomain, parsed.root) if part).lower()
    if not text:
        return 0, ""

    index = load_keyword_index()
    keys: set[str] = set()
    if index.substring_pattern is not None:
        joined = _LABEL_SEPARATORS.sub("", text)
        keys.update(m.group() for m in index.substring_pattern.finditer(joined))
    tokens = {_normalize(t) for t in _LABEL_SEPARATORS.split(text)}
    keys.update(tokens & index.token_keys)

    if not keys:
        return 0, ""

    matched = sorted(keys, key=lambda k: (-index.entries[k][1], k))
    score = min(sum(index.entries[k][1] for k in matched), MAX_KEYWORD_SCORE)
    names = ", ".join(index.entries[k][0] for k in matched)
    return score, f"phishing keywords in domain: {names}"


def check_critical_keyword_in_root(parsed: ParsedDomain, event: CertEvent) -> tuple[int, str]:
    """Add a flat bonus when a critical keyword appears in the registered root label.

    Uses the same matching as ``check_keywords`` restricted to ``parsed.root``:
    critical keys of at least ``MIN_SUBSTRING_LENGTH`` characters match as
    substrings of the root without separators, shorter ones as whole tokens.
    Scores ``CRITICAL_IN_ROOT_SCORE`` once, whatever the number of matches.
    """
    root = parsed.root.lower()
    if not root:
        return 0, ""
    if _is_legit_domain(parsed.fqdn.lower(), load_brand_index().legit_domains):
        return 0, ""

    index = load_keyword_index()
    keys: set[str] = set()
    if index.critical_pattern is not None:
        joined = _LABEL_SEPARATORS.sub("", root)
        keys.update(m.group() for m in index.critical_pattern.finditer(joined))
    keys.update({_normalize(t) for t in _LABEL_SEPARATORS.split(root)} & index.critical_token_keys)

    if not keys:
        return 0, ""
    names = ", ".join(sorted(index.entries[k][0] for k in keys))
    return CRITICAL_IN_ROOT_SCORE, f"critical keyword in registered domain: {names}"


def check_environment_label(parsed: ParsedDomain, event: CertEvent) -> tuple[int, str]:
    """Slightly lower the score of subdomains naming a non-production environment.

    A label matches when it is, or contains as a hyphen-delimited token, one of
    ``dev``, ``test``, ``staging``, ``preview``, ``uat``, ``sandbox``, ``poc``,
    ``pocs`` or ``pr-<number>``.
    """
    for label in parsed.subdomain.lower().split("."):
        if _ENVIRONMENT_LABEL.search(label):
            return ENVIRONMENT_LABEL_SCORE, f"environment label in subdomain: {label}"
    return 0, ""


@lru_cache(maxsize=1)
def load_ca_index() -> tuple[tuple[str, IssuerTier], ...]:
    """Load the issuer referential once, as ``(pattern, tier)`` pairs sorted longest first."""
    with CA_FILE.open(encoding="utf-8") as fh:
        document = yaml.safe_load(fh)

    entries: dict[str, IssuerTier] = {}
    for name, tier in (document.get("tiers") or {}).items():
        info = IssuerTier(int(tier.get("score", 0)), tier.get("label") or name)
        for issuer in tier.get("issuers") or []:
            key = _normalize(issuer)
            if key:
                entries[key] = info
    return tuple(sorted(entries.items(), key=lambda item: len(item[0]), reverse=True))


def check_certificate_authority(parsed: ParsedDomain, event: CertEvent) -> tuple[int, str]:
    """Weigh the certificate issuer: free automated CAs add points, OV/EV CAs remove some.

    The issuer is normalized like keywords and matched by substring against
    ``certificate_authorities.yaml``; the longest pattern wins. Official
    domains and unknown issuers score 0.
    """
    issuer = _normalize(event.issuer or "")
    if not issuer:
        return 0, ""
    if _is_legit_domain(parsed.fqdn.lower(), load_brand_index().legit_domains):
        return 0, ""

    for pattern, tier in load_ca_index():
        if pattern in issuer:
            return tier.score, f"{tier.label}: {event.issuer}"
    return 0, ""
