"""Alert delivery to the terminal and the live stream."""

import sys

from src.output.stream_server import AlertBroadcaster


class AlertDispatcher:
    """Write alerts to stdout and publish them to the stream clients."""

    def __init__(
        self,
        to_terminal: bool = True,
        broadcaster: AlertBroadcaster | None = None,
    ) -> None:
        self._to_terminal = to_terminal
        self._broadcaster = broadcaster
        self.sent = 0

    async def dispatch(self, alert: str) -> bool:
        """Emit an alert to every configured output; tell whether a stream client got it."""
        self.sent += 1
        if self._to_terminal:
            print(alert, file=sys.stdout, flush=True)
        if self._broadcaster is None:
            return False
        return self._broadcaster.publish(alert) > 0
