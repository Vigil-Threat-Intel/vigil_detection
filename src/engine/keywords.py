"""Phishing keyword referential, shared by the brand and context rules."""

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from src.engine.domain_parser import ParsedDomain

KEYWORDS_FILE = Path(__file__).resolve().parents[1] / "data" / "phishing_keywords.yaml"
KEYWORD_SCORE = 10
PATTERN_SCORE = 20
MIN_SUBSTRING_LENGTH = 5

# Subdomain labels created by hosting panels and common tooling.
HOSTING_LABELS = frozenset({"admin", "cpcontacts", "mail", "preview", "webmail"})

_LABEL_SEPARATORS = re.compile(r"[.\-_]")
_NON_ALNUM = re.compile(r"[^a-z0-9]")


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

    A multi-word pattern outweighs a plain keyword that normalizes to the same key.
    """
    with KEYWORDS_FILE.open(encoding="utf-8") as fh:
        document = yaml.safe_load(fh)

    entries: dict[str, tuple[str, int]] = {}
    for section, score in (("keywords", KEYWORD_SCORE), ("patterns", PATTERN_SCORE)):
        for words in (document.get(section) or {}).values():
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


def find_keywords(text: str) -> set[str]:
    """Return the normalized keywords found in a lowercase domain text."""
    index = load_keyword_index()
    keys: set[str] = set()
    if index.substring_pattern is not None:
        joined = _LABEL_SEPARATORS.sub("", text)
        keys.update(m.group() for m in index.substring_pattern.finditer(joined))
    tokens = {_normalize(t) for t in _LABEL_SEPARATORS.split(text)}
    keys.update(tokens & index.token_keys)
    return keys


def has_suspect_keyword(parsed: ParsedDomain) -> bool:
    """Tell whether a keyword remains once ordinary hosting labels are ignored.

    ``mail.axa.example.com`` has none. The root is read in full: its owner chose
    every word of it, so ``axa-mail.com`` has one.
    """
    subdomain = [
        token
        for token in _LABEL_SEPARATORS.split(parsed.subdomain.lower())
        if token not in HOSTING_LABELS
    ]
    return bool(find_keywords(".".join([*subdomain, parsed.root.lower()])))
