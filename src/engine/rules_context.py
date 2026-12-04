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
CRITICAL_KEYWORD_SCORE = 15
SUSPICIOUS_KEYWORD_SCORE = 5
PATTERN_SCORE = 20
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
    return KeywordIndex(entries, pattern, short_keys)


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
