"""Contextual heuristics not tied to a specific brand."""

from src.core.queue_manager import CertEvent
from src.engine.domain_parser import ParsedDomain
from src.engine.keywords import find_keywords, load_keyword_index
from src.engine.rules_brand import _is_legit_domain, load_brand_index

MAX_KEYWORD_SCORE = 40


def check_keywords(parsed: ParsedDomain, event: CertEvent) -> tuple[int, str]:
    """Spot phishing keywords in the subdomain and root of the FQDN.

    Long keywords match as substrings of the label text with separators removed,
    which catches glued words such as ``paypalsecurelogin``. Short keywords only
    match a whole label token. The public suffix is ignored, and so are official
    brand domains. Each distinct keyword scores ``KEYWORD_SCORE`` and each
    multi-word pattern ``PATTERN_SCORE``, capped at ``MAX_KEYWORD_SCORE`` so that
    keywords alone never reach the default alert threshold.

    Args:
        parsed: Domain split into root, subdomains and TLD.
        event: Originating event (unused).

    Returns:
        A ``(score, reason)`` tuple. ``(0, "")`` if no keyword is found.
    """
    if _is_legit_domain(parsed.fqdn.lower(), load_brand_index().legit_domains):
        return 0, ""

    text = ".".join(part for part in (parsed.subdomain, parsed.root) if part).lower()
    if not text:
        return 0, ""

    keys = find_keywords(text)
    if not keys:
        return 0, ""

    index = load_keyword_index()
    matched = sorted(keys, key=lambda k: (-index.entries[k][1], k))
    score = min(sum(index.entries[k][1] for k in matched), MAX_KEYWORD_SCORE)
    names = ", ".join(index.entries[k][0] for k in matched)
    return score, f"phishing keywords in domain: {names}"
