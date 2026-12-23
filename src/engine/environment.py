"""Recognition of development and test environments."""

import re
from dataclasses import replace

from src.engine.domain_parser import ParsedDomain

_ENVIRONMENT_TOKEN = re.compile(
    r"(?:dev|develop|test|tests|testing|qa|uat|sit|sqa|stg|stage|staging"
    r"|ppe|preprod|nonprod|sandbox|dogfood)\d*"
)
_TOKEN_SEPARATORS = re.compile(r"[.\-_]")


def is_dev_environment(parsed: ParsedDomain) -> bool:
    """Tell whether a whole token of the subdomain or root names a non-production environment."""
    tokens = _TOKEN_SEPARATORS.split(f"{parsed.subdomain}.{parsed.root}".lower())
    return any(_ENVIRONMENT_TOKEN.fullmatch(token) for token in tokens)


def scoring_view(parsed: ParsedDomain) -> ParsedDomain:
    """Return the domain the rules must score.

    The subdomain of a development environment is dropped: internal hostnames
    often contain brands and keywords. The registered domain is always scored,
    so ``dev.paypal-login.com`` still alerts.
    """
    if not parsed.registered_domain or not is_dev_environment(parsed):
        return parsed
    return replace(parsed, fqdn=parsed.registered_domain, subdomain="")
