# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
import threading
import time
from types import SimpleNamespace

import pytest

from pqc_compass import cli
from pqc_compass.model import Observation


def fake_probe(log):
    active: dict[str, int] = {}
    lock = threading.Lock()

    def probe(scheme, host, port, args, path=""):
        with lock:
            active[host] = active.get(host, 0) + 1
            log["max_per_host"] = max(log.get("max_per_host", 0), active[host])
            log["max_total"] = max(log.get("max_total", 0), sum(active.values()))
        time.sleep(0.05)
        with lock:
            active[host] -= 1
        return [Observation(f"{scheme}://{host}:{port}", "tls", "key-exchange", "x25519", "negotiated")], []
    return probe


TARGETS = ["a.example:443", "b.example:443", "a.example:25", "c.example:443",
           "gopher://x.example", "B.example:993"]


def run(monkeypatch, workers):
    log: dict = {}
    monkeypatch.setattr(cli, "_probe_one", fake_probe(log))
    args = SimpleNamespace(workers=workers, delay=0.0, quiet=True, timeout=1.0)
    obs, errors = cli._collect_network(TARGETS, args)
    return [o.target for o in obs], errors, log


def test_parallel_keeps_order_and_one_probe_per_host(monkeypatch):
    order, errors, log = run(monkeypatch, 4)
    assert order == ["tls://a.example:443", "tls://b.example:443", "smtp://a.example:25",
                     "tls://c.example:443", "imaps://B.example:993"]
    assert len(errors) == 1 and errors[0].startswith("gopher://x.example")
    assert log["max_per_host"] == 1          # hard rule 2: never two probes at one host
    assert log["max_total"] > 1              # but different hosts do overlap


def test_one_worker_is_sequential(monkeypatch):
    order, _, log = run(monkeypatch, 1)
    assert log["max_total"] == 1
    assert order[0] == "tls://a.example:443"


@pytest.mark.parametrize("value", ["0", "17", "-1"])
def test_workers_bounds(value):
    with pytest.raises(SystemExit):
        cli.main(["scan", "--workers", value, "example.com"])
