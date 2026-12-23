"""Heuristics related to brand impersonation."""

import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from src.core.queue_manager import CertEvent
from src.engine.domain_parser import ParsedDomain
from src.engine.keywords import has_suspect_keyword

BRANDS_FILE = Path(__file__).resolve().parents[1] / "data" / "brands_legits_domain.yaml"
TYPOSQUATS_FILE = Path(__file__).resolve().parents[1] / "data" / "brands_typosquats.yaml"
COMMON_WORDS_FILE = Path(__file__).resolve().parents[1] / "data" / "common_word_labels.yaml"
BRAND_IN_SUBDOMAIN_SCORE = 40
BRAND_IN_ROOT_SCORE = 40
GENERIC_BRAND_IN_ROOT_SCORE = 20
TYPOSQUAT_SCORE = 60
WEAK_TYPOSQUAT_SCORE = 30
TLD_SWAP_SCORE = 30
SHORT_ROOT_LENGTH = 4
MIN_SUBSTRING_LENGTH = 5
MIN_TOKEN_LENGTH = 2
# Shorter brand names (ING, UPS, EE) only count next to a suspect keyword.
MIN_STANDALONE_LENGTH = 4

_LABEL_SEPARATORS = re.compile(r"[.\-_]")
_NON_ALNUM = re.compile(r"[^a-z0-9]")


@dataclass(frozen=True, slots=True)
class BrandIndex:
    """Lookup structures built from the brand referential."""

    names: dict[str, str]
    legit_domains: frozenset[str]
    substring_pattern: re.Pattern | None
    token_keys: frozenset[str]
    generic_keys: frozenset[str]


@dataclass(frozen=True, slots=True)
class TyposquatMatch:
    """Official domain, technique and brands behind a typosquatting variant."""

    domain: str
    technique: str
    brands: tuple[str, ...]


def _normalize(text: str) -> str:
    """Lowercase, strip accents and drop non-alphanumeric characters."""
    return _NON_ALNUM.sub("", unicodedata.normalize("NFKD", text.lower()))


def _name_pattern(name: str) -> str:
    """Return a regex for a name; only its own word breaks may hold a separator.

    ``Crédit Agricole`` matches ``creditagricole`` and ``credit-agricole``, but
    ``Gmail`` does not match ``img.mail``.
    """
    decomposed = unicodedata.normalize("NFKD", name.lower())
    text = "".join(c for c in decomposed if not unicodedata.combining(c))
    return r"[.\-_]?".join(word for word in _NON_ALNUM.split(text) if word)


@lru_cache(maxsize=1)
def load_brand_index() -> BrandIndex:
    """Load the brand referential once. Short and token-only keys only match whole tokens."""
    with BRANDS_FILE.open(encoding="utf-8") as fh:
        document = yaml.safe_load(fh)
    entries = document["brands"]
    generic = frozenset(_normalize(n) for n in document.get("generic_names") or [])
    token_only = {_normalize(n) for n in document.get("token_only_names") or []}

    names: dict[str, str] = {}
    patterns: dict[str, set[str]] = {}
    legit: set[str] = set()
    for entry in entries:
        for name in (entry["brand"], *(entry.get("aliases") or [])):
            key = _normalize(name)
            if key:
                names.setdefault(key, entry["brand"])
                patterns.setdefault(key, set()).add(_name_pattern(name))
        for field in ("domains", "related_domains"):
            legit.update(d.lower() for d in entry.get(field) or [])

    substring_keys = {
        k for k in names if len(k) >= MIN_SUBSTRING_LENGTH and k not in token_only
    }
    long_keys = sorted(substring_keys, key=len, reverse=True)
    alternatives = [p for k in long_keys for p in sorted(patterns[k])]
    pattern = re.compile("|".join(alternatives)) if alternatives else None
    short_keys = frozenset(
        k for k in names if len(k) >= MIN_TOKEN_LENGTH and k not in substring_keys
    )
    return BrandIndex(names, frozenset(legit), pattern, short_keys, generic)


@lru_cache(maxsize=1)
def load_typosquat_index() -> dict[str, TyposquatMatch]:
    """Load the generated variants as a variant -> match lookup table."""
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    with TYPOSQUATS_FILE.open(encoding="utf-8") as fh:
        document = yaml.load(fh, Loader=loader)

    index: dict[str, TyposquatMatch] = {}
    for entry in document["domains"]:
        brands = tuple(entry["brands"])
        for technique, variants in entry["variants"].items():
            match = TyposquatMatch(entry["domain"], technique, brands)
            for variant in variants:
                index.setdefault(variant, match)
    return index


@lru_cache(maxsize=1)
def load_common_words() -> frozenset[str]:
    """Load the variant labels that are dictionary words."""
    with COMMON_WORDS_FILE.open(encoding="utf-8") as fh:
        return frozenset(yaml.safe_load(fh)["labels"])


def variant_label(variant: str, match: TyposquatMatch) -> str:
    """Return the registered label of a variant, such as ``book`` for ``face.book.com``."""
    suffix = match.domain.split(".", 1)[1]
    return variant.removesuffix(f".{suffix}").rsplit(".", 1)[-1]


def _typosquat_score(variant: str, match: TyposquatMatch) -> int:
    """Score a variant; dictionary words and short official roots are weak signals."""
    if match.technique == "tld_swap":
        return TLD_SWAP_SCORE
    if variant_label(variant, match) in load_common_words():
        return WEAK_TYPOSQUAT_SCORE
    short = len(match.domain.split(".", 1)[0]) <= SHORT_ROOT_LENGTH
    if short and match.technique not in ("homoglyph", "prefix_token"):
        return WEAK_TYPOSQUAT_SCORE
    return TYPOSQUAT_SCORE


@lru_cache(maxsize=1)
def load_lookalike_tokens() -> dict[str, TyposquatMatch]:
    """Map look-alike root labels, such as ``paypa1``, to the domain they imitate.

    Only homoglyphs and digit substitutions are kept: the other techniques
    produce too many dictionary words to be matched outside the exact domain.
    """
    tokens: dict[str, TyposquatMatch] = {}
    for variant, match in load_typosquat_index().items():
        if match.technique in ("tld_swap", "dot_insertion", "prefix_token"):
            continue
        label = variant.split(".", 1)[0]
        official = match.domain.split(".", 1)[0]
        if len(official) < MIN_SUBSTRING_LENGTH or "-" in label or label == official:
            continue
        has_new_digit = any(c.isdigit() and c not in official for c in label)
        if match.technique == "homoglyph" or has_new_digit:
            tokens.setdefault(label, match)
    return tokens


def _is_legit_domain(fqdn: str, legit_domains: frozenset[str]) -> bool:
    """Tell whether an FQDN is, or sits under, an official domain."""
    labels = fqdn.split(".")
    return any(".".join(labels[i:]) in legit_domains for i in range(len(labels)))



def check_typosquatting(parsed: ParsedDomain, event: CertEvent) -> tuple[int, str]:
    """Match the FQDN or a parent domain against known typosquatting variants."""
    if _is_legit_domain(parsed.fqdn, load_brand_index().legit_domains):
        return 0, ""

    variants = load_typosquat_index()
    labels = parsed.fqdn.lower().split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        match = variants.get(candidate)
        if match is None:
            continue
        score = _typosquat_score(candidate, match)
        short = len(match.domain.split(".", 1)[0]) < MIN_STANDALONE_LENGTH
        if short and not has_suspect_keyword(parsed):
            score = min(score, WEAK_TYPOSQUAT_SCORE)
        return (
            score,
            f"typosquatting of {match.domain} ({match.technique}): {candidate}",
        )
    return 0, ""


def check_brand_in_subdomain(parsed: ParsedDomain, event: CertEvent) -> tuple[int, str]:
    """Detect a brand name in the subdomain of an unrelated domain."""
    if not parsed.subdomain:
        return 0, ""

    index = load_brand_index()
    if _is_legit_domain(parsed.fqdn, index.legit_domains):
        return 0, ""

    subdomain = parsed.subdomain.lower()
    candidates: list[str] = []
    if index.substring_pattern is not None:
        candidates.extend(
            _normalize(m.group()) for m in index.substring_pattern.finditer(subdomain)
        )
    tokens = {_normalize(t) for t in _LABEL_SEPARATORS.split(subdomain)}
    candidates.extend(tokens & index.token_keys)

    if not candidates:
        return 0, ""

    best = max(candidates, key=len)
    if len(best) < MIN_STANDALONE_LENGTH and not has_suspect_keyword(parsed):
        return 0, ""
    target = parsed.registered_domain or parsed.fqdn
    return (
        BRAND_IN_SUBDOMAIN_SCORE,
        f"brand '{index.names[best]}' in subdomain of {target}",
    )


def check_brand_in_root(parsed: ParsedDomain, event: CertEvent) -> tuple[int, str]:
    """Detect a brand name, or a look-alike, among the hyphenated tokens of the root.

    Adjacent tokens are joined, so ``mondial-relay-colis`` matches Mondial Relay.
    A root that is only the brand name is left to ``check_typosquatting``.
    """
    tokens = [t for t in parsed.root.lower().split("-") if t]
    if len(tokens) < 2:
        return 0, ""

    index = load_brand_index()
    if _is_legit_domain(parsed.fqdn.lower(), index.legit_domains):
        return 0, ""

    size = len(tokens)
    joined = {
        "".join(tokens[i:j])
        for i in range(size)
        for j in range(i + 1, size + 1)
        if j - i < size
    }
    matches = [k for k in joined if len(k) >= MIN_TOKEN_LENGTH and k in index.names]
    if any(len(k) < MIN_STANDALONE_LENGTH for k in matches) and not has_suspect_keyword(parsed):
        matches = [k for k in matches if len(k) >= MIN_STANDALONE_LENGTH]
    if matches:
        best = max(matches, key=lambda k: (k not in index.generic_keys, len(k), k))
        score = (
            GENERIC_BRAND_IN_ROOT_SCORE
            if best in index.generic_keys
            else BRAND_IN_ROOT_SCORE
        )
        return score, f"brand '{index.names[best]}' in root of {parsed.registered_domain}"

    lookalikes = load_lookalike_tokens()
    for token in tokens:
        match = lookalikes.get(token)
        if match is not None:
            return (
                BRAND_IN_ROOT_SCORE,
                f"look-alike of {match.domain} in root of {parsed.registered_domain}: {token}",
            )
    return 0, ""
