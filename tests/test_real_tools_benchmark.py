"""Unit tests for the real-tool repeated netns benchmark harness."""

import json
import socket
from threading import Thread
from types import SimpleNamespace

import pytest

from scripts import netns_real_tools_benchmark as bench


def test_summarize_latencies_handles_empty_and_percentiles():
    assert bench.summarize_latencies([]) == {
        "count": 0, "min": None, "median": None, "p95": None, "max": None,
    }
    stats = bench.summarize_latencies([1.2, 0.8, None, 2.5, 1.0])
    assert stats == {"count": 4, "min": 0.8, "median": 1.1, "p95": 2.5, "max": 2.5}


def test_summarize_trials_computes_rates_and_false_block_exposure():
    trials = [
        {
            "trial": 1,
            "scenarios": {
                "PORTSCAN": {"vector": "PORTSCAN", "tool": "python-tcp-connect", "status": "mitigated",
                             "detection_source": "model", "mitigation_latency_seconds": 0.5},
                "BRUTE_FORCE": {"vector": "BRUTE_FORCE", "tool": "hydra", "status": "mitigated",
                                "detection_source": "rule", "mitigation_latency_seconds": 1.0},
                "DOS": {"vector": "DOS", "tool": "curl-concurrent", "status": "missed",
                        "detection_source": None, "mitigation_latency_seconds": None},
            },
            "benign_exposure": {"requests_attempted": 12, "requests_succeeded": 12, "false_blocked_ips": []},
        },
        {
            "trial": 2,
            "scenarios": {
                "PORTSCAN": {"vector": "PORTSCAN", "tool": "python-tcp-connect", "status": "mitigated",
                             "detection_source": "model", "mitigation_latency_seconds": 0.7},
                "BRUTE_FORCE": {"vector": "BRUTE_FORCE", "tool": "hydra", "status": "mitigated",
                                "detection_source": "rule", "mitigation_latency_seconds": 1.4},
                "DOS": {"vector": "DOS", "tool": "curl-concurrent", "status": "mitigated",
                        "detection_source": "rule", "mitigation_latency_seconds": 2.2},
            },
            "benign_exposure": {"requests_attempted": 15, "requests_succeeded": 14, "false_blocked_ips": ["10.210.0.10"]},
        },
    ]
    summary = bench.summarize_trials(trials)
    assert summary["by_vector"]["PORTSCAN"]["mitigation_rate"] == 1.0
    assert summary["by_vector"]["BRUTE_FORCE"]["tool"] == "hydra"
    assert summary["by_vector"]["DOS"]["mitigation_rate"] == 0.5
    assert summary["benign_exposure"]["source_trials"] == 6
    assert summary["benign_exposure"]["false_blocked_source_trials"] == 1
    assert summary["benign_exposure"]["false_block_rate"] == round(1 / 6, 6)


def test_handle_ftp_connection_dialogue():
    server_sock, client_sock = socket.socketpair()
    thread = Thread(target=bench.handle_ftp_connection, args=(server_sock, 2), daemon=True)
    thread.start()
    try:
        with client_sock:
            client_sock.settimeout(2.0)
            assert client_sock.recv(128).startswith(b"220 ")
            client_sock.sendall(b"USER labuser\r\n")
            assert client_sock.recv(128).startswith(b"331 ")
            client_sock.sendall(b"PASS wrong1\r\n")
            assert client_sock.recv(128).startswith(b"530 ")
            client_sock.sendall(b"USER labuser\r\n")
            assert client_sock.recv(128).startswith(b"331 ")
            client_sock.sendall(b"PASS wrong2\r\n")
            assert client_sock.recv(128).startswith(b"530 ")
            assert client_sock.recv(128) == b""
    finally:
        thread.join(timeout=2.0)


@pytest.mark.parametrize("arguments", [
    ["--parent-netns", "different"],
    ["--attack", "BRUTE_FORCE", "--source", "10.210.0.3", "--work-dir", "/tmp"],
    ["--probe", "10.210.0.2"],
])
def test_real_tools_benchmark_refuses_host_interfaces(monkeypatch, arguments):
    monkeypatch.setattr(bench, "command", lambda *a, **kw: SimpleNamespace(stdout=json.dumps([{"ifname": "lo"}, {"ifname": "eth0"}])))
    with pytest.raises(SystemExit) as caught:
        bench.main(arguments)
    assert caught.value.code == 2
