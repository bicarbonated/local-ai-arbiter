from __future__ import annotations

import pytest

import cai_runtime.client as client_module
from cai_runtime.client import Client, ClientWaitTimeout


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class _FailingHTTP:
    def __init__(self, clock: _Clock) -> None:
        self.clock = clock
        self.attempts = 0

    def request(self, method: str, url: str, headers: dict[str, str], body=None):
        del method, url, headers, body
        self.attempts += 1
        self.clock.now += 0.001
        raise OSError("connection refused")


def test_wait_result_uses_bounded_backoff_on_immediate_transport_failure(monkeypatch) -> None:
    clock = _Clock()
    http = _FailingHTTP(clock)
    client = Client("client-a", "a" * 64, http=http)
    monkeypatch.setattr(client_module.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(client_module.time, "sleep", clock.sleep)

    with pytest.raises(ClientWaitTimeout) as caught:
        client.wait_result("0" * 32, timeout_seconds=1.0)

    assert caught.value.ticket == "0" * 32
    assert clock.sleeps
    assert 2 <= http.attempts <= 8
    assert all(0 < value <= 2.0 for value in clock.sleeps)
    assert clock.sleeps[:3] == pytest.approx([0.1, 0.2, 0.4])
    assert sum(clock.sleeps) <= 1.0