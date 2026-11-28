"""Synthetic packet regressions; these do not establish capture-to-CSV parity."""

import json
from hashlib import sha256
import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from ml_engine import predictor
from ml_engine.preprocess import SELECTED_COLUMNS
from sniffer import main as sniffer_main
from sniffer.extractor import FlowTable, parse
from sniffer.main import run

A, B = "10.0.0.1", "10.0.0.2"
T0 = 1_700_000_000


def test_interleaved_clients_with_same_ports_remain_separate_flows(packet_factory):
    clients = ["192.168.10.10", "192.168.10.11", "192.168.10.20", "192.168.10.21", "192.168.10.22"]
    target = "10.220.0.10"
    packets = [packet_factory(0, ip, target, TCP(sport=40000, dport=80, flags="S"))
               for ip in clients]
    packets += [packet_factory(1000, target, ip, TCP(sport=80, dport=40000, flags="SA"))
                for ip in clients]
    emitted = []
    run(packets, emitted.append)
    assert len(emitted) == len(clients)
    assert {flow["Src IP"] for flow in emitted} == set(clients)
    for flow in emitted:
        assert flow["Dst IP"] == target
        assert flow["Src Port"] == 40000 and flow["Dst Port"] == 80
        assert flow["Total Fwd Packet"] == flow["Total Bwd packets"] == 1


@pytest.fixture
def packet_factory():
    def packet(us, src, dst, l4, payload=b"", pad=0):
        """Frame at T0 + us microseconds with optional Ethernet padding."""
        raw = bytes(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                    / IP(src=src, dst=dst) / l4 / payload)
        frame = Ether(raw + b"\0" * pad)
        frame.time = T0 + us / 1_000_000
        return frame
    return packet


@pytest.fixture
def tcp_packet(packet_factory):
    def tcp(us, forward, flags, payload=b"", pad=0):
        src, dst, sport, dport = (A, B, 40000, 80) if forward else (B, A, 80, 40000)
        return packet_factory(us, src, dst, TCP(sport=sport, dport=dport, flags=flags), payload, pad)
    return tcp


def collect_flows(packets):
    completed = []
    run(iter(packets), completed.append)
    return completed


def test_port_scan_probe_feature_shape(tcp_packet):
    (flow,) = collect_flows([tcp_packet(0, True, "S", pad=6), tcp_packet(44, False, "RA", pad=6)])
    assert set(flow) == set(SELECTED_COLUMNS) | {
        "Src IP", "Dst IP", "flow_start_usec", "flow_end_usec", "flow_emitted_usec"}
    expected = {
        "Src Port": 40000, "Dst Port": 80, "Protocol": 6, "Flow Duration": 44,
        "Total Fwd Packet": 1, "Total Bwd packets": 1, "Packet Length Max": 0,
        "SYN Flag Count": 1, "RST Flag Count": 1, "ACK Flag Count": 1, "FIN Flag Count": 0,
    }
    assert {key: flow[key] for key in expected} == expected
    assert flow["Flow Packets/s"] == pytest.approx(2 / 44e-6)


def test_teardown_then_syn_reuse_splits_and_keeps_client_direction(tcp_packet):
    first, second = collect_flows([
        tcp_packet(0, False, "SA"),  # Capture starts mid-handshake.
        tcp_packet(10, True, "A"),
        tcp_packet(20, True, "PA", b"x" * 100),
        tcp_packet(30, False, "A", b"y" * 300),
        tcp_packet(40, True, "FA"), tcp_packet(50, False, "FA"),
        tcp_packet(60, True, "A"),
        tcp_packet(1000, True, "S"), tcp_packet(1010, False, "SA"),
    ])
    assert (first["Src IP"], first["Src Port"], first["Dst Port"], first["Total Fwd Packet"],
            first["Total Bwd packets"], first["Flow Duration"]) == (A, 40000, 80, 4, 3, 60)
    assert (first["Packet Length Min"], first["Packet Length Max"], first["FIN Flag Count"],
            first["SYN Flag Count"], first["PSH Flag Count"], first["ACK Flag Count"]) == (0, 300, 2, 1, 1, 7)
    assert first["Average Packet Size"] == pytest.approx(400 / 7)
    assert first["Flow IAT Mean"] == pytest.approx(10)
    assert (second["Src Port"], second["Total Fwd Packet"], second["Total Bwd packets"],
            second["Flow Duration"]) == (40000, 1, 1, 10)


def test_udp_timeout_keeps_direction_and_single_packets_are_dropped(packet_factory):
    def udp(us, forward, src=A, dst=B):
        sport, dport = (5353, 53) if forward else (53, 5353)
        return packet_factory(us, src if forward else dst, dst if forward else src,
                              UDP(sport=sport, dport=dport), b"q" * 20)

    first, second = collect_flows([
        udp(0, True), udp(1_000_000, False), udp(121_000_000, False),
        udp(122_000_000, True), udp(5, True, "10.0.0.9", "10.0.0.8"),
    ])
    assert (first["Src Port"], first["Total Fwd Packet"], first["Total Bwd packets"],
            first["Packet Length Max"]) == (5353, 1, 1, 20)
    assert (second["Src Port"], second["Total Fwd Packet"], second["Total Bwd packets"]) == (5353, 1, 1)


def test_torn_down_flow_waits_for_grace(tcp_packet):
    table = FlowTable(termination_grace=5)
    for frame in (tcp_packet(0, True, "S"), tcp_packet(44, False, "RA")):
        table.add(parse(frame))
    last = parse(tcp_packet(44, False, "RA")).ts
    assert table.expire(last + 4_000_000) == []
    assert len(table.expire(last + 6_000_000)) == 1
    assert table.flush() == []  # Already emitted once.


def test_loopback_and_unbuilt_or_fragmented_packets(packet_factory):
    unbuilt = IP(src=A, dst=A) / TCP(sport=40000, dport=80, flags="S") / b"abc"
    unbuilt.time = T0
    reply = IP(src=A, dst=A) / TCP(sport=80, dport=40000, flags="SA")
    reply.time = T0 + 10e-6
    frag = packet_factory(20, A, B, TCP(sport=40000, dport=80, flags="A"))
    frag[IP].frag = 1
    (flow,) = collect_flows([unbuilt, reply, frag])
    assert (flow["Total Fwd Packet"], flow["Total Bwd packets"], flow["Packet Length Max"]) == (1, 1, 3)


@pytest.mark.parametrize("dataset_name", ["friday", "unified"])
def test_cli_skips_invalid_flows_and_continues(dataset_name, train_dataset, dataset_cases, monkeypatch, capsys):
    run = train_dataset(next(c for c in dataset_cases if c.name == dataset_name))
    capsys.readouterr()
    valid = run.raw.iloc[0][SELECTED_COLUMNS].to_dict()
    monkeypatch.setattr(sniffer_main, "start_capture", lambda *a: iter(()))
    monkeypatch.setattr(sniffer_main, "run", lambda p, cb, g: (cb({**valid, "Flow IAT Mean": -1}), cb(valid)))
    override = ["--dataset", "friday"] if dataset_name == "friday" else []
    sniffer_main.main(["-r", "synthetic.pcap", "--predict", *override])
    out, err = capsys.readouterr()
    assert json.loads(out)["label"] in run.config.classes
    assert "Dropped invalid flow" in err
    assert "Inference summary: dropped_flows=1" in err


def test_cli_isolates_unexpected_inference_errors_without_stopping_capture(
        train_dataset, dataset_cases, monkeypatch, capsys):
    run = train_dataset(next(c for c in dataset_cases if c.name == "unified"))
    capsys.readouterr()
    valid = run.raw.iloc[0][SELECTED_COLUMNS].to_dict()
    calls = {"n": 0}
    real_predict = predictor.predict

    def flaky_predict(features, dataset="unified"):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("transient estimator failure")
        return real_predict(features, dataset=dataset)

    monkeypatch.setattr(predictor, "predict", flaky_predict)
    monkeypatch.setattr(sniffer_main, "start_capture", lambda *a: iter(()))
    monkeypatch.setattr(sniffer_main, "run", lambda p, cb, g: (cb(valid), cb(valid)))
    sniffer_main.main(["-r", "synthetic.pcap", "--predict"])
    out, err = capsys.readouterr()
    lines = out.strip().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["label"] in run.config.classes
    assert "Dropped flow due to inference error (RuntimeError): transient estimator failure" in err
    assert "Inference summary: dropped_flows=1" in err


def test_cli_response_connects_predictions_to_dry_run_audit(
        train_dataset, dataset_cases, response_event_factory, monkeypatch, capsys, tmp_path):
    trained = train_dataset(next(c for c in dataset_cases if c.name == "unified"))
    capsys.readouterr()
    prediction = response_event_factory().to_dict()
    monkeypatch.setattr(predictor, "predict", lambda *a, **kw: {
        key: prediction[key] for key in ("label", "confidence", "probabilities")})
    flows = [{**trained.raw.iloc[0][SELECTED_COLUMNS].to_dict(),
              "Src IP": "10.10.0.9", "Dst IP": "10.10.0.2", "Src Port": 40000 + i}
             for i in range(4)]
    monkeypatch.setattr(sniffer_main, "start_capture", lambda *a: iter(()))
    monkeypatch.setattr(sniffer_main, "run", lambda p, cb, g: [cb(flow) for flow in flows])
    path = tmp_path / "alerts.jsonl"
    sniffer_main.main(["-r", "synthetic.pcap", "--predict", "--respond", "--alert-log", str(path)])
    out, err = capsys.readouterr()
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert len(out.splitlines()) == len(records) == 4
    assert [r["decision"]["action"] for r in records] == ["alert", "alert", "candidate", "candidate"]
    assert records[2]["firewall"]["status"] == "would_block"
    assert records[3]["firewall"]["status"] == "already_simulated"
    assert records[0]["event"]["source"] == "pcap"
    assert records[0]["event"]["model_sha256"] == sha256(trained.bundle_path.read_bytes()).hexdigest()
    assert '"would_block": 1' in err
    assert '"dropped": 0' in err


@pytest.mark.parametrize("options", [[], ["--predict", "--queue-size", "0"],
    ["--predict", "--response-confidence", "nan"], ["--predict", "--protect", "bad"]])
def test_cli_rejects_invalid_response_options(options, capsys):
    with pytest.raises(SystemExit) as caught:
        sniffer_main.main(["-r", "synthetic.pcap", "--respond", *options])
    assert caught.value.code == 2
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize("options", [
    ["-r", "unused.pcap", "--linger-seconds", "1"],
    ["-i", "unused", "--predict", "--respond", "--linger-seconds", "1"],
    ["-r", "unused.pcap", "--predict", "--respond", "--linger-seconds", "nan"],
    ["-r", "unused.pcap", "--predict", "--respond", "--linger-seconds", "-1"],
    ["-r", "unused.pcap", "--predict", "--respond", "--linger-seconds", "3601"],
])
def test_cli_rejects_invalid_linger_before_starting_capture(options, capsys):
    with pytest.raises(SystemExit) as caught:
        sniffer_main.main(options)
    assert caught.value.code == 2
    assert "--linger-seconds" in capsys.readouterr().err


def test_linger_keeps_polling_worker_health_until_deadline(monkeypatch, manual_clock):
    from types import SimpleNamespace
    checked = []
    monkeypatch.setattr(sniffer_main.time, "monotonic", manual_clock)
    monkeypatch.setattr(sniffer_main.time, "sleep", manual_clock.advance)
    sniffer_main.linger(SimpleNamespace(check_health=lambda: checked.append(True)), 1)
    assert len(checked) >= 10


def test_linger_surfaces_worker_failure():
    class FailedWorker:
        def check_health(self):
            raise RuntimeError("sender stopped")
    with pytest.raises(RuntimeError, match="sender stopped"):
        sniffer_main.linger(FailedWorker(), 1)


def test_live_capture_raises_scapy_bufsize_and_reloads_unknown_iface(monkeypatch):
    from sniffer import capture

    class FakeIfaces(dict):
        reloaded = False
        def reload(self):
            self.reloaded = True

    class FakeSniffer:
        running = True
        def __init__(self, iface, filter, prn, store):
            self.thread = type("T", (), {"is_alive": lambda self: True})()
        def start(self):
            pass
        def stop(self):
            self.running = False

    fake_conf = type("Conf", (), {"bufsize": 65536, "ifaces": FakeIfaces()})()
    monkeypatch.setattr(capture, "conf", fake_conf)
    monkeypatch.setattr(capture, "AsyncSniffer", FakeSniffer)
    gen = capture.start_capture(iface="veth-new")
    assert next(gen) is None
    gen.close()
    assert fake_conf.bufsize >= capture.LIVE_CAPTURE_BUFSIZE
    assert fake_conf.ifaces.reloaded is True


def test_cli_burst_rule_flags_wire_into_policy_and_validate(
        train_dataset, dataset_cases, monkeypatch, capsys, tmp_path):
    trained = train_dataset(next(c for c in dataset_cases if c.name == "unified"))
    capsys.readouterr()
    for bad in (["--auth-burst-flows", "0"], ["--flood-burst-flows", "0"], ["--burst-window", "0"]):
        with pytest.raises(SystemExit) as caught:
            sniffer_main.main(["-r", "in.pcap", "--predict", "--respond", *bad])
        assert caught.value.code == 2

    captured = {}

    class SpyDispatcher:
        def __init__(self, *args, policy=None, **kwargs):
            captured["policy"] = policy
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def stats(self):
            return {}

    monkeypatch.setattr("backend.worker.ResponseDispatcher", SpyDispatcher)
    monkeypatch.setattr(sniffer_main, "start_capture", lambda *a: iter(()))
    monkeypatch.setattr(sniffer_main, "run", lambda *a: None)
    assert trained.bundle_path.exists()
    sniffer_main.main([
        "-r", "in.pcap", "--predict", "--respond",
        "--no-burst-rules", "--auth-burst-flows", "5", "--flood-burst-flows", "12", "--burst-window", "4.5",
        "--alert-log", str(tmp_path / "burst.jsonl"),
    ])
    capsys.readouterr()
    policy = captured["policy"]
    assert policy.burst_rules is False
    assert policy.auth_burst_flows == 5
    assert policy.flood_burst_flows == 12
    assert policy.burst_window == 4.5


def test_live_capture_drops_new_packets_at_capacity_and_recovers(monkeypatch, caplog):
    from threading import Event, Thread
    from sniffer import capture

    produced = Event()
    callback = []

    class BurstSniffer:
        running = False

        def __init__(self, *, prn, **kwargs):
            callback.append(prn)
            def burst():
                for packet in range(6):
                    prn(packet)
                produced.set()
            self.thread = Thread(target=burst, daemon=True)

        def start(self):
            self.running = True
            self.thread.start()
            assert produced.wait(2), "callback blocked when the consumer was idle"

        def stop(self):
            self.thread.join(2)
            self.running = False

    monkeypatch.setattr(capture, "LIVE_PACKET_CAPACITY", 3)
    monkeypatch.setattr(capture, "AsyncSniffer", BurstSniffer)
    packets = capture.start_capture()
    try:
        assert next(packets) == 0
        callback[0](6)
        assert [next(packets) for _ in range(3)] == [1, 2, 6]
        assert "dropped=3" in caplog.text
        assert "lag_seconds=" in caplog.text
    finally:
        packets.close()


def test_raw_frame_parser_matches_scapy_parse_across_l2_and_l4_variants():
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import CookedLinux, Dot1Q, Ether
    from sniffer.extractor import parse

    frames = [
        ("Ether", Ether() / IP(src="192.168.10.10", dst="10.220.0.10") / TCP(sport=50001, dport=80, flags="PA") / b"GET / HTTP/1.0\r\n\r\n"),
        ("Ether", Ether() / Dot1Q(vlan=10) / IP(src="192.168.10.11", dst="10.220.0.10") / UDP(sport=5353, dport=53) / b"dns"),
        ("CookedLinux", CookedLinux() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=8, code=0) / b"ping"),
        ("Raw", IP(src="10.0.0.3", dst="10.0.0.4") / TCP(sport=1234, dport=443, flags="S")),
        ("Ether", Ether() / IP(src="10.0.0.5", dst="10.0.0.6", frag=1) / UDP(sport=1, dport=2)),
        ("Ether", Ether() / IPv6(src="::1", dst="::2") / TCP(sport=100, dport=80)),
    ]
    for idx, (link_type, pkt) in enumerate(frames):
        ts = 1700000000.123456 + idx
        pkt.time = ts
        assert parse((link_type, bytes(pkt), ts)) == parse(pkt)
