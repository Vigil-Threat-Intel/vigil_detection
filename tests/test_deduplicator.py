import asyncio

import pytest

from main import engine_worker
from src.core.queue_manager import CertEvent, QueueManager
from src.engine.domain_parser import DomainParser
from src.engine.scorer import Scorer, ScoreResult
from src.output.deduplicator import AlertDeduplicator, load_shared_hosts
from src.output.dispatcher import AlertDispatcher
from src.output.formatter import AlertFormatter
from src.output.stream_server import AlertBroadcaster

HOUR = 3600.0
PARSER = DomainParser()


def alert(domain: str, at: float = 0.0, score: int = 50) -> ScoreResult:
    event = CertEvent(domain=domain, issuer="CA", serial="01", is_precert=True, seen_at=at)
    return ScoreResult(event=event, parsed=PARSER.parse(domain), score=score)


def deliver(deduplicator: AlertDeduplicator, result: ScoreResult) -> bool:
    if not deduplicator.admit(result):
        return False
    deduplicator.confirm(result)
    return True


@pytest.mark.parametrize("repeat", ["paypal-login.com", "www.paypal-login.com", "a.b.paypal-login.com"])
def test_registered_domain_alerts_once(repeat):
    deduplicator = AlertDeduplicator()
    assert deliver(deduplicator, alert("paypal-login.com"))
    assert not deliver(deduplicator, alert(repeat, at=24 * HOUR - 1))
    assert deliver(deduplicator, alert("netflix-login.com", at=24 * HOUR - 1))
    assert deduplicator.suppressed == 1


def test_domain_alerts_again_after_24_hours_with_the_count_held_back():
    deduplicator = AlertDeduplicator()
    deliver(deduplicator, alert("paypal-login.com"))
    deliver(deduplicator, alert("www.paypal-login.com", at=HOUR))
    deliver(deduplicator, alert("www.paypal-login.com", at=2 * HOUR))
    later = alert("paypal-login.com", at=24 * HOUR)
    assert deliver(deduplicator, later)
    assert AlertFormatter.to_dict(later)["suppressed"] == 2


def test_higher_score_alerts_again_at_once():
    deduplicator = AlertDeduplicator()
    assert deliver(deduplicator, alert("paypal-login.com", score=50))
    assert deliver(deduplicator, alert("secure.paypal-login.com", at=1, score=60))
    assert not deliver(deduplicator, alert("secure.paypal-login.com", at=2, score=60))
    assert not deliver(deduplicator, alert("paypal-login.com", at=3, score=50))


@pytest.mark.parametrize("host", ["github.io", "cpanel.site", *load_shared_hosts()])
def test_each_customer_of_a_shared_host_alerts(host):
    deduplicator = AlertDeduplicator()
    assert deliver(deduplicator, alert(f"paypal-login.{host}"))
    assert deliver(deduplicator, alert(f"netflix-login.{host}"))
    assert not deliver(deduplicator, alert(f"www.paypal-login.{host}"))


def test_zero_ttl_disables_deduplication():
    deduplicator = AlertDeduplicator(ttl=0)
    assert all(deliver(deduplicator, alert("paypal-login.com")) for _ in range(3))


def test_full_cache_forgets_the_oldest_domain():
    deduplicator = AlertDeduplicator(max_domains=2)
    for domain in ("a.com", "b.com", "c.com"):
        deliver(deduplicator, alert(domain))
    assert not deliver(deduplicator, alert("c.com"))
    assert not deliver(deduplicator, alert("b.com"))
    assert deliver(deduplicator, alert("a.com"))


def test_publish_counts_only_the_clients_that_got_the_alert():
    broadcaster = AlertBroadcaster(client_queue_size=1)
    assert broadcaster.publish("nobody") == 0
    broadcaster.subscribe()
    assert broadcaster.publish("first") == 1
    assert broadcaster.publish("queue full") == 0


def test_alert_that_no_client_got_does_not_hold_back_the_next_one():
    async def process(deduplicator, broadcaster, domain):
        queue = QueueManager()
        dispatcher = AlertDispatcher(to_terminal=False, broadcaster=broadcaster)
        worker = asyncio.create_task(
            engine_worker(queue, Scorer(), deduplicator, AlertFormatter(), dispatcher)
        )
        queue.publish(CertEvent(domain=domain, issuer="CA", serial="01", is_precert=True))
        await queue.join()
        worker.cancel()

    async def scenario():
        deduplicator, broadcaster = AlertDeduplicator(), AlertBroadcaster()
        await process(deduplicator, broadcaster, "paypal-login.com")
        client = broadcaster.subscribe()
        await process(deduplicator, broadcaster, "www.paypal-login.com")
        await process(deduplicator, broadcaster, "www.paypal-login.com")
        return client.qsize(), deduplicator.suppressed

    assert asyncio.run(scenario()) == (1, 1)
