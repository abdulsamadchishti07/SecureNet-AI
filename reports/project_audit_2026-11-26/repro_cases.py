"""Audit regressions: assert intended invariants against the unchanged application.

Failures are evidence for the audit, not changes to the default test suite.
All databases/files are temporary. Firewall commands use an in-memory fake.
Run from the repository root with: .venv/bin/python -m pytest <this-file> -v
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from backend.config import DISABLED_NOTIFICATION_ENV, Settings
from backend.firewall import FirewallController
from backend.fw_client import FwHelperClient, nft_block_command
from backend.fw_helper import FwHelperServer
from backend.main import create_app
from backend.manage import bootstrap_admin
from backend.models import User
from backend.outbox import Outbox
from backend.worker import ResponseDispatcher
from ml_engine.datasets import get_dataset
from ml_engine.preprocess import SELECTED_COLUMNS
from sniffer.events import DetectionEvent


@pytest.fixture(autouse=True)
def isolated_notifications(monkeypatch):
    for name, value in DISABLED_NOTIFICATION_ENV.items():
        monkeypatch.setenv(name, value)


@pytest.fixture
def runtime(tmp_path):
    config = Settings(DATABASE_URL="sqlite:///" + str(tmp_path / "audit.sqlite"),
                      SECRET_KEY="audit-user-" * 5, SENSOR_API_TOKEN="audit-sensor-" * 5)
    engine = create_engine(config.DATABASE_URL, connect_args={"check_same_thread": False})
    app = create_app(config, engine=engine)
    with TestClient(app) as client:
        user_id = bootstrap_admin(engine, "audit_admin", "audit@example.com", "AuditPassword123!")
        yield SimpleNamespace(config=config, engine=engine, app=app, client=client, user_id=user_id,
                              sensor={"X-Sensor-Token": config.SENSOR_API_TOKEN, "X-Sensor-ID": config.SENSOR_ID})
    engine.dispose()


def event(label="PORTSCAN", ip="10.10.0.9"):
    features = dict.fromkeys(SELECTED_COLUMNS, 1.0)
    features.update({"Src Port": 40000, "Dst Port": 80, "Protocol": 6})
    probs = dict.fromkeys(get_dataset("unified").classes, 0.0)
    probs[label] = .99
    probs["BENIGN" if label != "BENIGN" else "PORTSCAN"] = .01
    return DetectionEvent(src_ip=ip, dst_ip="10.10.0.2", features=features,
                          label=label, confidence=.99, probabilities=probs, model_scope="unified",
                          model_sha256="a" * 64, source="live").to_dict()


def login(runtime):
    return runtime.client.post("/api/auth/login", data={
        "username": "audit_admin", "password": "AuditPassword123!"}).json()


@pytest.mark.parametrize("mode", ["dry_run", "enforced"])
def test_existing_block_accepts_a_different_new_threat(runtime, mode):
    class Helper:
        def block(self, ip, ttl, block_id):
            return {"status": "blocked", "command": nft_block_command(ip, ttl)}
    firewall = FirewallController(mode=mode, helper_client=Helper(), allow_unprotected=True)
    statuses = []
    for label in ("PORTSCAN", "DOS"):
        sample = event(label)
        proposal = firewall.block_ip(sample["src_ip"], label)
        response = runtime.client.post("/api/alerts/ingest", headers=runtime.sensor, json={
            "event": sample, "decision": {"action": "candidate", "reason": "repeated_high_score_flows",
                                           "evidence_count": 3}, "firewall": proposal})
        statuses.append(response.status_code)
    assert statuses == [201, 201], f"Changing attack class loses the second event: {statuses}"


def test_logout_revocation_survives_api_restart(runtime):
    token = login(runtime)["refresh_token"]
    assert runtime.client.post("/api/auth/logout", json={"refresh_token": token}).status_code == 200
    assert runtime.client.post("/api/auth/refresh", json={"refresh_token": token}).status_code == 401
    with TestClient(create_app(runtime.config, engine=runtime.engine)) as restarted:
        response = restarted.post("/api/auth/refresh", json={"refresh_token": token})
    assert response.status_code == 401, "Logged-out token becomes valid after a fresh app starts"


def test_concurrent_refresh_consumes_token_once(runtime, monkeypatch):
    token = login(runtime)["refresh_token"]
    rendezvous = Barrier(2)
    original = runtime.app.state.session_factory

    # A barrier at the real DB lookup deterministically exercises the ordinary
    # interleaving after the revocation lookup, before the token is revoked.
    def session_factory():
        session = original()
        real_get = session.get
        def lookup(entity, *args, **kwargs):
            if entity is User:
                rendezvous.wait(timeout=5)
            return real_get(entity, *args, **kwargs)
        session.get = lookup
        return session
    monkeypatch.setattr(runtime.app.state, "session_factory", session_factory)
    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(lambda _: runtime.client.post(
            "/api/auth/refresh", json={"refresh_token": token}).status_code, range(2)))
    assert sorted(statuses) == [200, 401], f"Both requests consumed one refresh token: {statuses}"


def test_helper_duplicate_daemon_cannot_replace_live_socket(tmp_path):
    commands = []
    def runner(args, stdin_text=None):
        commands.append((args, stdin_text))
        return 0, ""
    path = tmp_path / "helper.sock"
    first = FwHelperServer(path, runner=runner).start()
    second = FwHelperServer(path, runner=runner)
    try:
        client = FwHelperClient(path)
        client.start()
        client.block("10.10.0.9", 60, str(uuid4()))
        accepted = False
        try:
            second.start()
        except (RuntimeError, FileExistsError, OSError):
            pass
        else:
            accepted = True
            newcomer = FwHelperClient(path)
            newcomer.start()
        assert not accepted, "Second daemon replaced the socket and initialized the same nftables table"
    finally:
        second.close()
        first.close()


def test_helper_shutdown_reports_failed_rollback(tmp_path):
    def runner(args, stdin_text=None):
        return (1, "audit deletion failure") if args[:3] == ["nft", "delete", "table"] else (0, "")
    helper = FwHelperServer(tmp_path / "unused.sock", runner=runner)
    assert helper.handle_request({"op": "hello"})["ok"]
    error = None
    try:
        helper.close()
    except (RuntimeError, OSError) as exc:
        error = str(exc)
    assert error is not None, "Helper stopped its watchdog and returned success with table_active=True"


def test_other_response_mode_cannot_starve_valid_commands(tmp_path):
    worker = ResponseDispatcher(tmp_path / "audit.jsonl", firewall=SimpleNamespace(mode="enforced"))
    worker._outbox = Outbox(tmp_path / "outbox.sqlite", "audit")
    commands = [{"command_id": str(uuid4()), "block_id": str(uuid4()), "ip": "10.10.0.9",
                 "operation": "unblock", "mode": mode} for mode in ("dry_run", "enforced")]
    try:
        worker._receive_commands(commands)
        assert worker._commands.qsize() == 1
        assert worker._commands.get_nowait()["command_id"] == commands[1]["command_id"]
    finally:
        worker._outbox.close()


def test_rule_reason_and_threat_must_agree(runtime):
    sample = event("BENIGN")
    response = runtime.client.post("/api/alerts/ingest", headers=runtime.sensor, json={
        "event": sample, "decision": {"action": "candidate", "reason": "rule:auth_burst",
                                       "evidence_count": 10, "threat": "DOS"},
        "firewall": FirewallController().block_ip(sample["src_ip"], "DOS")})
    assert response.status_code == 422, "Accepted conflicting rule identity: UI says DOS, SQL stats say BRUTE_FORCE"


def test_calibration_accepts_dispatcher_logs_with_reconciliation(tmp_path):
    import json
    from sniffer.calibration import load_events
    sample = event()
    path = tmp_path / "dispatcher.jsonl"
    path.write_text("\n".join(json.dumps(row) for row in [
        {"record_type": "reconcile", "mode": "enforced", "active_block_ids": [],
         "reason": "startup_rollback"},
        {"record_type": "detection", "event": sample},
    ]) + "\n")
    assert len(load_events(path)) == 1


def test_capture_backlog_is_bounded(monkeypatch):
    from queue import Queue
    from sniffer import capture
    queues = []
    def make_queue(*args, **kwargs):
        q = Queue(*args, **kwargs)
        queues.append(q)
        return q
    class Producer:
        running = True
        def __init__(self, iface, filter, prn, store):
            self.callback = prn
            self.thread = SimpleNamespace(is_alive=lambda: True)
        def start(self):
            for item in range(20000):
                self.callback(item)
        def stop(self):
            self.running = False
    monkeypatch.setattr(capture, "queue", SimpleNamespace(Queue=make_queue, Empty=__import__("queue").Empty))
    monkeypatch.setattr(capture, "AsyncSniffer", Producer)
    monkeypatch.setattr(capture, "conf", SimpleNamespace(bufsize=capture.LIVE_CAPTURE_BUFSIZE, ifaces={"audit": 1}))
    stream = capture.start_capture(iface="audit")
    try:
        assert next(stream) == 0
        assert queues[0].maxsize > 0, f"Unbounded capture queue accepted {queues[0].qsize()} waiting packets"
    finally:
        stream.close()
