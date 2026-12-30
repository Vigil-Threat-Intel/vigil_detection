"""Suppression of repeated alerts for the same domain."""

from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path

import yaml

from src.engine.domain_parser import DomainParser
from src.engine.scorer import ScoreResult

SHARED_HOSTS_FILE = Path(__file__).resolve().parents[1] / "data" / "shared_hosts.yaml"
DEFAULT_TTL = 86400.0
MAX_DOMAINS = 100_000


@dataclass(slots=True)
class LastAlert:
    """Last alert a client received for one domain, and the repeats held back since."""

    seen_at: float
    score: int
    suppressed: int = 0


def load_shared_hosts() -> tuple[str, ...]:
    """Load the services where each customer gets a subdomain."""
    with SHARED_HOSTS_FILE.open(encoding="utf-8") as fh:
        return tuple(yaml.safe_load(fh)["suffixes"])


class AlertDeduplicator:
    """Hold back the alerts of a domain reported within ``ttl`` seconds, unless the score rises."""

    def __init__(self, ttl: float = DEFAULT_TTL, max_domains: int = MAX_DOMAINS) -> None:
        self._ttl = ttl
        self._max_domains = max_domains
        self._parser = DomainParser(private_suffixes=True, extra_suffixes=load_shared_hosts())
        self._last_alerts: OrderedDict[str, LastAlert] = OrderedDict()
        self.suppressed = 0

    def admit(self, result: ScoreResult) -> bool:
        """Tell whether an alert must be sent; a repeat is counted and held back."""
        last = self._last_alerts.get(self._key(result))
        if last is None:
            return True
        if result.event.seen_at - last.seen_at < self._ttl and result.score <= last.score:
            last.suppressed += 1
            self.suppressed += 1
            return False
        result.suppressed = last.suppressed
        return True

    def confirm(self, result: ScoreResult) -> None:
        """Start the window of a domain once a client has received its alert."""
        key = self._key(result)
        self._last_alerts[key] = LastAlert(result.event.seen_at, result.score)
        self._last_alerts.move_to_end(key)
        if len(self._last_alerts) > self._max_domains:
            self._last_alerts.popitem(last=False)

    def _key(self, result: ScoreResult) -> str:
        fqdn = result.event.domain
        return self._parser.parse(fqdn).registered_domain or fqdn
