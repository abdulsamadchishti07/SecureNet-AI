"""Capacity measurement arithmetic and refusal of host traffic generation."""

from pathlib import Path
import subprocess
import sys

from scripts import netns_load_benchmark as load


def test_latency_percentiles_use_measured_samples():
    assert load.percentile([], .95) is None
    assert load.percentile([.5, .1, .3, .2, .4], .5) == .3
    assert load.percentile([.5, .1, .3, .2, .4], .95) == .5


def test_traffic_driver_rejects_host_network(tmp_path):
    result = subprocess.run([
        sys.executable, '-m', 'scripts.netns_load_benchmark', '--client',
        '--source', load.LOAD_IPS[0], '--output-dir', str(tmp_path),
    ], cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=10)
    assert result.returncode == 2
    assert 'private lab client namespace' in result.stderr
    assert list(tmp_path.iterdir()) == []


def test_processing_delays_use_capture_availability_and_observation(tmp_path):
    import json
    import sqlite3

    with sqlite3.connect(tmp_path / 'lab.sqlite3') as db:
        db.execute('CREATE TABLE alerts (src_ip TEXT, payload TEXT)')
        for source, observed in ((load.LOAD_IPS[0], '2026-11-28T00:00:00.250000+00:00'),
                                 (load.LOAD_IPS[0], '2026-11-28T00:00:00.750000+00:00'),
                                 ('192.0.2.1', '2026-11-28T00:05:00+00:00')):
            body = {'event': {'capture_available_at': '2026-11-28T00:00:00+00:00', 'observed_at': observed}}
            db.execute('INSERT INTO alerts VALUES (?,?)', (source, json.dumps(body)))
    delay = load.processing_delays(tmp_path, (load.LOAD_IPS[0],))
    assert delay == {'samples': 2, 'p50_seconds': .25, 'p95_seconds': .75, 'max_seconds': .75}


def test_capture_socket_drop_counters_are_saved_once(monkeypatch, tmp_path):
    import json
    import socket
    import struct
    import scapy.arch.linux
    from scapy.config import conf
    from sniffer import main as sensor

    output = tmp_path / 'socket.json'
    monkeypatch.setenv('SECURENET_BENCHMARK_SOCKET_STATS', str(output))
    reads = []

    class Socket:
        statistics_reads = 0

        def getsockopt(self, level, option, *args):
            reads.append((level, option))
            if level == socket.SOL_SOCKET:
                return 425984
            self.statistics_reads += 1
            return struct.pack('II', 10, 1) if self.statistics_reads == 1 else struct.pack('II', 100, 7)

    class Listener:
        def __init__(self):
            self.ins, self.closed = Socket(), False

        def close(self):
            self.closed = True

    monkeypatch.setattr(scapy.arch.linux, 'L2ListenSocket', Listener)
    original = conf.L2listen

    def close_capture():
        listener = conf.L2listen()
        listener.close()
        listener.close()

    monkeypatch.setattr(sensor, 'main', close_capture)
    load.run_instrumented_sensor()
    assert json.loads(output.read_text()) == {
        'packets_received': 100, 'kernel_packet_drops': 7, 'socket_rcvbuf_bytes': 425984,
        'startup_packets_received': 10, 'startup_kernel_packet_drops': 1}
    assert reads.count((263, 6)) == 2
    assert conf.L2listen is original
