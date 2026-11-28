"""Bounded HTTP capacity measurements using the existing private gateway lab."""

import argparse
import asyncio
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time

ROOT = Path(__file__).resolve().parents[1]
TARGET = '10.220.0.10'
LOAD_IPS = tuple(f'192.168.10.{100 + index}' for index in range(100))
STAGES = {
    'enforced': ((5, 1), (10, 1), (20, 1), (40, 1), (40, 2), (100, 1), (100, 2)),
    'dry-run': ((20, 2), (20, 3), (20, 4), (20, 5), (20, 10), (100, 2), (100, 3)),
}


def percentile(values, quantile):
    return sorted(values)[max(0, math.ceil(len(values) * quantile) - 1)] if values else None


def available_mb():
    rows = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())
    return int(rows['MemAvailable'].split()[0]) / 1024


def process_usage(pid):
    try:
        stat = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        pages = int(Path(f'/proc/{pid}/statm').read_text().split()[1])
        return {'cpu_seconds': (int(stat[11]) + int(stat[12])) / os.sysconf('SC_CLK_TCK'),
                'rss_mb': pages * os.sysconf('SC_PAGE_SIZE') / (1024 ** 2)}
    except (OSError, IndexError, ValueError):
        return None


async def generate_requests(source, rate, seconds):
    """Open-loop normal HTTP workload with bounded outstanding connections."""
    loop = asyncio.get_running_loop()
    start = loop.time()
    deadline = start + seconds
    pending = set()
    latencies = []
    counts = {'scheduled': 0, 'started': 0, 'succeeded': 0, 'failed': 0, 'generator_shed': 0}

    async def exchange():
        writer = None
        try:
            reader, writer = await asyncio.open_connection(TARGET, 80, local_addr=(source, 0))
            writer.write(b'GET /capacity-check HTTP/1.0\r\nHost: lab\r\n\r\n')
            await writer.drain()
            reply = await reader.read(4096)
            return reply.startswith(b'HTTP/1.1 200 OK') and reply.endswith(b'OK')
        finally:
            if writer is not None:
                writer.close()
                await writer.wait_closed()

    async def request():
        began = loop.time()
        try:
            ok = await asyncio.wait_for(exchange(), timeout=1)
        except (OSError, TimeoutError):
            ok = False
        counts['succeeded' if ok else 'failed'] += 1
        latencies.append(loop.time() - began)

    tick = start
    while tick < deadline:
        await asyncio.sleep(max(0, tick - loop.time()))
        if loop.time() >= deadline:
            break
        counts['scheduled'] += 1
        if len(pending) >= 8:
            counts['generator_shed'] += 1
        else:
            counts['started'] += 1
            task = asyncio.create_task(request())
            pending.add(task)
            task.add_done_callback(pending.discard)
        tick += 1 / rate
    if pending:
        await asyncio.gather(*pending)
    await asyncio.sleep(max(0, deadline - loop.time()))
    return {**counts, 'source_ip': source, 'rate_per_second': rate, 'seconds': seconds,
            'start_monotonic': start, 'end_monotonic': loop.time(), 'latency_seconds': latencies}


def database_counts(work, ips):
    with sqlite3.connect(work / 'lab.sqlite3', timeout=3) as db:
        placeholders = ','.join('?' for _ in ips)
        flows = db.execute(f'SELECT count(*) FROM alerts WHERE src_ip IN ({placeholders})', ips).fetchone()[0]
        blocks = db.execute(f'SELECT ip,threat,status FROM blocked_ips WHERE ip IN ({placeholders})', ips).fetchall()
        labels = dict(db.execute(f'SELECT label,count(*) FROM alerts WHERE src_ip IN ({placeholders}) GROUP BY label', ips))
    with sqlite3.connect(work / 'outbox.sqlite3', timeout=3) as db:
        outbox = dict(db.execute('SELECT state,count(*) FROM messages GROUP BY state'))
    return {'persisted_load_flows': flows, 'load_client_blocks': blocks, 'raw_labels': labels, 'outbox': outbox}


def processing_delays(work, ips):
    with sqlite3.connect(work / 'lab.sqlite3', timeout=3) as db:
        placeholders = ','.join('?' for _ in ips)
        payloads = db.execute(f'SELECT payload FROM alerts WHERE src_ip IN ({placeholders})', ips).fetchall()
    delays = []
    for (payload,) in payloads:
        event = json.loads(payload)['event']
        if event.get('capture_available_at'):
            delays.append((datetime.fromisoformat(event['observed_at']) -
                           datetime.fromisoformat(event['capture_available_at'])).total_seconds())
    return {'samples': len(delays), 'p50_seconds': percentile(delays, .5),
            'p95_seconds': percentile(delays, .95), 'max_seconds': max(delays, default=None)}


def interface_counts():
    result = subprocess.run(['ip', '-j', '-s', 'link', 'show', 'br-lan'],
                            capture_output=True, text=True, check=True, timeout=3)
    info = json.loads(result.stdout)[0]
    stats = info.get('stats64', info.get('stats', {}))
    return {name: sum(stats.get(direction, {}).get(name, 0) for direction in ('rx', 'tx'))
            for name in ('packets', 'bytes', 'dropped', 'errors')}


def run_instrumented_sensor():
    """Read Linux receive statistics at socket close without changing capture settings."""
    from scapy.arch.linux import L2ListenSocket
    from scapy.config import conf
    from sniffer.main import main as sensor_main

    path = Path(os.environ['SECURENET_BENCHMARK_SOCKET_STATS'])
    original = conf.L2listen

    class MeasuredSocket(L2ListenSocket):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            # Scapy briefly uses a minimum receive buffer while binding and
            # flushing its socket. Report that startup window separately.
            self.startup_packets, self.startup_drops = struct.unpack(
                'II', self.ins.getsockopt(263, 6, 12)[:8])

        def close(self):
            if not self.closed and getattr(self, 'ins', None):
                try:
                    received, dropped = struct.unpack('II', self.ins.getsockopt(263, 6, 12)[:8])
                    path.write_text(json.dumps({
                        'packets_received': received, 'kernel_packet_drops': dropped,
                        'startup_packets_received': self.startup_packets,
                        'startup_kernel_packet_drops': self.startup_drops,
                        'socket_rcvbuf_bytes': self.ins.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                    }) + '\n')
                except OSError as exc:
                    path.write_text(json.dumps({'error': type(exc).__name__}) + '\n')
            super().close()

    conf.L2listen = MeasuredSocket
    try:
        sensor_main()
    finally:
        conf.L2listen = original


def run_stage(args):
    from scripts import netns_virtual_rpi_gateway as gateway
    from scripts.netns_multi_attack_lab import wait_until

    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    if (not args.parent_netns or os.readlink('/proc/self/ns/net') == args.parent_netns
            or {link['ifname'] for link in links} != {'lo'}):
        raise RuntimeError('A fresh private gateway namespace is required')
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    work = args.output_dir
    ips = LOAD_IPS[:args.clients]
    # Multiplex up to 100 real independent client IPs across up to 10 namespaces so RSS stays bounded.
    group_count = min(len(ips), 10)
    ip_groups = [ips[i::group_count] for i in range(group_count)]
    # AF_UNIX names are limited to 107 bytes on Linux. Keep report placement
    # independent of the socket path by using a private short-lived alias.
    runtime = tempfile.TemporaryDirectory(prefix='snload-', dir='/tmp')
    short_work = Path(runtime.name) / 'w'
    short_work.symlink_to(work, target_is_directory=True)

    class CapacityLab(gateway.VirtualRpiGateway):
        def __init__(self):
            super().__init__(short_work, namespace_lifetime=300, block_seconds=120)
            self.components = {}
            self.group_ns = []
            self.env['SECURENET_BENCHMARK_SOCKET_STATS'] = str(work / 'socket-statistics.json')

        def setup(self):
            super().setup()
            gw_ns = os.readlink('/proc/self/ns/net')
            for g_idx, group_ips in enumerate(ip_groups):
                proc = self.launch(['unshare', '--net', 'sleep', str(self.namespace_lifetime)], f'load-ns-{g_idx}')
                wait_until(lambda p=proc: os.readlink(f'/proc/{p.pid}/ns/net') != gw_ns)
                self.group_ns.append((proc, group_ips))
                for ip in group_ips:
                    self.hosts[ip] = proc
                port_if = f'loadp-{g_idx}'
                gateway.command(['ip', 'link', 'add', port_if, 'type', 'veth', 'peer', 'name', 'veth-client'])
                gateway.command(['ip', 'link', 'set', port_if, 'master', 'br-lan'])
                gateway.command(['ip', 'link', 'set', port_if, 'up'])
                gateway.command(['ip', 'link', 'set', 'veth-client', 'netns', str(proc.pid)])
                host_net = ['nsenter', f'--net=/proc/{proc.pid}/ns/net']
                gateway.command([*host_net, 'ip', 'link', 'set', 'lo', 'up'])
                gateway.command([*host_net, 'ip', 'link', 'set', 'veth-client', 'up'])
                for ip in group_ips:
                    gateway.command([*host_net, 'ip', 'addr', 'add', f'{ip}/24', 'dev', 'veth-client'])
                gateway.command([*host_net, 'ip', 'route', 'replace', 'default', 'via', gateway.GW_LAN_IP, 'dev', 'veth-client'])

        def launch(self, command, name):
            if name == 'sensor':
                command = [sys.executable, '-c',
                           'from scripts.netns_load_benchmark import run_instrumented_sensor; run_instrumented_sensor()',
                           *command[3:]]
            process = super().launch(command, name)
            if name in ('sensor', 'helper', 'api'):
                self.components[name] = process.pid
            return process

        def sensor_start(self, name='sensor'):
            if args.profile == 'enforced':
                return super().sensor_start(name)
            self.sensor = self.launch([
                sys.executable, '-m', 'sniffer.main', '-i', 'br-lan', '-f', 'ip',
                '--termination-grace', '0.1', '--predict', '--respond',
                '--alert-log', str(short_work / 'alerts.jsonl'), '--outbox', str(short_work / 'outbox.sqlite3'),
                '--api-url', self.api_base,
            ], name)

    lab = CapacityLab()
    report = {'profile': args.profile, 'clients': args.clients, 'rps_per_client': args.rate,
              'offered_requests_per_second': args.clients * args.rate, 'duration_seconds': args.seconds,
              'status': 'error', 'recorded_at': datetime.now(timezone.utc).isoformat()}
    stopping = Event()
    guard = Event()
    samples = []
    drivers = []
    monitor = None

    def sample_resources():
        while not stopping.is_set():
            components = {name: usage for name, pid in lab.components.items()
                          if (usage := process_usage(pid)) is not None}
            clients_mb = sum((process_usage(process.pid) or {}).get('rss_mb', 0) for process in drivers)
            victim_mb = (process_usage(lab.victim_srv.pid) or {}).get('rss_mb', 0)
            free = available_mb()
            total = clients_mb + victim_mb + sum(row['rss_mb'] for row in components.values())
            sample = {'monotonic': time.monotonic(), 'available_mb': free, 'components': components,
                      'clients_rss_mb': clients_mb, 'victim_rss_mb': victim_mb, 'lab_rss_mb': total}
            try:
                with sqlite3.connect(work / 'outbox.sqlite3', timeout=.1) as db:
                    sample['outbox_pending'] = db.execute("SELECT count(*) FROM messages WHERE state='PENDING'").fetchone()[0]
            except sqlite3.Error:
                sample['outbox_pending'] = None
            samples.append(sample)
            if free < 1024 or total > 2048 or components.get('sensor', {}).get('rss_mb', 0) > 1024:
                guard.set()
            stopping.wait(0.5)

    try:
        lab.setup()
        monitor = Thread(target=sample_resources, daemon=True)
        monitor.start()
        initial_interface = interface_counts()
        begin = time.monotonic()
        for index, (proc, group_ips) in enumerate(lab.group_ns):
            process = lab.launch([
                'nsenter', f'--net=/proc/{proc.pid}/ns/net', sys.executable,
                '-m', 'scripts.netns_load_benchmark', '--client',
                '--rate', str(args.rate), '--seconds', str(args.seconds),
                '--output-dir', str(work), '--source', *group_ips,
            ], f'load-{index}')
            drivers.append(process)
        attack_checked = False
        while any(process.poll() is None for process in drivers):
            if guard.is_set():
                raise RuntimeError('Resource guard reached: minimum free RAM 1 GiB, lab RSS 2 GiB, sensor RSS 1 GiB')
            if lab.sensor.poll() is not None:
                raise RuntimeError('Sensor exited during workload')
            if args.profile == 'enforced' and not attack_checked and time.monotonic() - begin >= 5:
                attack_checked = True
                try:
                    report['attacks_under_load'] = lab.run_simultaneous_vectors(18)
                except Exception as exc:
                    report['attacks_under_load'] = {'status': 'error', 'error': f'{type(exc).__name__}: {exc}'}
            time.sleep(0.2)
        if any(process.returncode for process in drivers):
            raise RuntimeError('A traffic generator failed')
        final_interface = interface_counts()
        workload_seconds = time.monotonic() - begin
        results = [json.loads((work / f'client-{ip}.json').read_text()) for ip in ips]
        totals = {name: sum(result[name] for result in results)
                  for name in ('scheduled', 'started', 'succeeded', 'failed', 'generator_shed')}
        latencies = [value for result in results for value in result['latency_seconds']]
        report['http'] = {**totals, 'success_rate': totals['succeeded'] / max(totals['started'], 1),
                          'measured_requests_per_second': totals['started'] / workload_seconds,
                          'measured_successes_per_second': totals['succeeded'] / workload_seconds,
                          'latency_p50_seconds': percentile(latencies, .5),
                          'latency_p95_seconds': percentile(latencies, .95),
                          'latency_p99_seconds': percentile(latencies, .99)}
        report['interface_delta'] = {key: final_interface[key] - initial_interface[key] for key in initial_interface}
        report['interface_packets_per_second'] = report['interface_delta']['packets'] / workload_seconds
        drained = time.monotonic()
        counts = database_counts(work, ips)
        while time.monotonic() - drained < 15 and (
                counts['persisted_load_flows'] < totals['succeeded'] or counts['outbox'].get('PENDING', 0)):
            if guard.is_set():
                raise RuntimeError('Resource guard reached during drain')
            time.sleep(.5)
            counts = database_counts(work, ips)
        report['drain_seconds'] = time.monotonic() - drained
        report['pipeline'] = counts
        report['processing_delay'] = processing_delays(work, ips)
        report['pipeline']['stored_flows_per_successful_request'] = counts['persisted_load_flows'] / max(totals['succeeded'], 1)
        report['workload_seconds_observed'] = workload_seconds
    except Exception as exc:
        report['error'] = f'{type(exc).__name__}: {exc}'
    finally:
        for process in drivers:
            if process.poll() is None:
                process.terminate()
        if hasattr(lab, 'sensor') and lab.sensor.poll() is None:
            lab.sensor.terminate()
            try:
                lab.sensor.wait(timeout=15)
            except subprocess.TimeoutExpired:
                lab.sensor.kill()
                lab.sensor.wait(timeout=3)
        stopping.set()
        if monitor is not None:
            monitor.join(timeout=3)
        try:
            lab.close()
        finally:
            runtime.cleanup()
        (work / 'resources.json').write_text(json.dumps(samples, indent=2) + '\n')
    log_path = work / 'sensor.log'
    log = log_path.read_text() if log_path.exists() else ''
    summaries = [json.loads(line.removeprefix('Response summary: '))
                 for line in log.splitlines() if line.startswith('Response summary: ')]
    report['response_summary'] = summaries[-1] if summaries else None
    report['capture_queue_drops'] = max([int(n) for n in re.findall(r'Live capture queue.*?dropped=(\d+)', log)], default=0)
    socket_stats = work / 'socket-statistics.json'
    report['capture_socket'] = json.loads(socket_stats.read_text()) if socket_stats.exists() else {}
    report['kernel_capture_socket_drops'] = report['capture_socket'].get('kernel_packet_drops')
    report['sensor_exit_code'] = lab.sensor.returncode if hasattr(lab, 'sensor') else None
    report['resource_guard_reached'] = guard.is_set()
    if samples:
        report['resources'] = {'peak_lab_rss_mb': max(row['lab_rss_mb'] for row in samples),
                               'minimum_available_mb': min(row['available_mb'] for row in samples),
                               'peak_sampled_outbox_pending': max(
                                   (row['outbox_pending'] for row in samples if row['outbox_pending'] is not None), default=None),
                               'components': {}}
        for name in ('sensor', 'api', 'helper'):
            rows = [(sample['monotonic'], sample['components'][name]) for sample in samples if name in sample['components']]
            if rows:
                span = max(rows[-1][0] - rows[0][0], .001)
                report['resources']['components'][name] = {
                    'peak_rss_mb': max(row['rss_mb'] for _, row in rows),
                    'cpu_percent_one_core': 100 * (rows[-1][1]['cpu_seconds'] - rows[0][1]['cpu_seconds']) / span,
                }
    if 'error' not in report:
        summary = report['response_summary'] or {}
        counts = report['pipeline']
        criteria = {'http_at_least_99_percent': report['http']['success_rate'] >= .99,
                    'generator_kept_up': report['http']['generator_shed'] == 0,
                    'stored_flows_cover_99_percent_of_successes': counts['persisted_load_flows'] >= .99 * report['http']['succeeded'],
                    'capture_queue_no_drops': report['capture_queue_drops'] == 0,
                    'kernel_capture_no_drops': report['kernel_capture_socket_drops'] == 0,
                    'response_queue_no_drops': summary.get('dropped') == 0,
                    'response_worker_healthy': summary.get('worker_failed') is False,
                    'outbox_drained': summary.get('api_pending') == summary.get('api_dead_letters') == 0,
                    'clean_sensor_shutdown': report['sensor_exit_code'] == 0}
        if args.profile == 'enforced':
            criteria['zero_benign_blocks'] = not counts['load_client_blocks']
            criteria['attacks_mitigated_under_load'] = report.get('attacks_under_load', {}).get('status') == 'mitigated'
        report['criteria'] = criteria
        report['status'] = 'passed' if all(criteria.values()) else 'limit_observed'
    (work / 'result.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'profile': args.profile, 'clients': args.clients, 'rate': args.rate,
                      'status': report['status'], 'http': report.get('http'),
                      'criteria': report.get('criteria'), 'error': report.get('error')}), flush=True)
    return report


def run_suite(args):
    output = args.output_dir
    output.mkdir(parents=True, exist_ok=False)
    paths = [ROOT / 'scripts/netns_load_benchmark.py', ROOT / 'scripts/netns_virtual_rpi_gateway.py',
             ROOT / 'sniffer/capture.py', ROOT / 'sniffer/extractor.py', ROOT / 'ml_engine/predictor.py',
             ROOT / 'ml_engine/models/unified_v1/inference_bundle.pkl']
    report = {'recorded_at': datetime.now(timezone.utc).isoformat(), 'host': platform.platform(),
              'cpu': next((line.split(':', 1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines()
                           if line.startswith('model name')), 'unknown'),
              'logical_cpus': os.cpu_count(), 'available_mb_at_start': available_mb(),
              'python': platform.python_version(), 'stages': [],
              'source_sha256': {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths},
              'limits': {'stage_seconds': args.seconds, 'max_load_clients': 100, 'max_outstanding_per_client': 8,
                         'min_free_mb': 1024, 'max_lab_rss_mb': 2048, 'max_sensor_rss_mb': 1024},
              'limitations': ['All components share one host.',
                              'Interface counters include protocol overhead and lab probe traffic.',
                              'The workload uses short unencrypted HTTP connections to one lab service.']}
    profiles = ('enforced', 'dry-run') if args.profile == 'all' else (args.profile,)
    for profile in profiles:
        for clients, rate in STAGES[profile]:
            if available_mb() < 1536:
                report['stopped_reason'] = 'Insufficient available host memory for another stage'
                break
            work = output / f'{profile}-{clients}clients-{rate}rps'
            work.mkdir(mode=0o700)
            isolation = ['unshare', '--net'] if os.getuid() == 0 else ['unshare', '--user', '--map-root-user', '--net']
            command = [*isolation, sys.executable, '-m', 'scripts.netns_load_benchmark', '--stage',
                       '--profile', profile, '--clients', str(clients), '--rate', str(rate),
                       '--seconds', str(args.seconds), '--output-dir', str(work),
                       '--parent-netns', os.readlink('/proc/self/ns/net')]
            with (work / 'driver.log').open('w') as stream:
                child = subprocess.Popen(command, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT,
                                         start_new_session=True)
                try:
                    exit_code = child.wait(timeout=args.seconds + 90)
                except BaseException:
                    child.terminate()
                    try:
                        child.wait(timeout=25)
                    except subprocess.TimeoutExpired:
                        os.killpg(child.pid, signal.SIGKILL)
                        child.wait(timeout=5)
                    raise
            result_path = work / 'result.json'
            if not result_path.exists():
                report['stages'].append({'profile': profile, 'clients': clients, 'rps_per_client': rate,
                                         'status': 'infrastructure_error', 'exit_code': exit_code,
                                         'log': str(work / 'driver.log')})
                break
            stage = json.loads(result_path.read_text())
            report['stages'].append(stage)
            (output / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
            print(json.dumps({'profile': profile, 'clients': clients, 'offered_rps': clients * rate,
                              'status': stage['status'], 'success_rate': stage.get('http', {}).get('success_rate'),
                              'capture_drops': stage.get('capture_queue_drops'),
                              'false_blocks': len(stage.get('pipeline', {}).get('load_client_blocks', [])),
                              'error': stage.get('error')}), flush=True)
            if stage['status'] != 'passed':
                break
    (output / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Capacity evidence saved in ' + str(output), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path,
                        default=ROOT / 'reports' / ('load_capacity_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')))
    parser.add_argument('--profile', choices=('all', 'enforced', 'dry-run'), default='all')
    parser.add_argument('--seconds', type=int, default=20)
    parser.add_argument('--stage', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--client', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--clients', type=int, default=5, help=argparse.SUPPRESS)
    parser.add_argument('--rate', type=int, default=1, help=argparse.SUPPRESS)
    parser.add_argument('--source', nargs='+', choices=LOAD_IPS, help=argparse.SUPPRESS)
    parser.add_argument('--parent-netns', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not 15 <= args.seconds <= 180 or not 1 <= args.clients <= 100 or not 1 <= args.rate <= 20:
        parser.error('Bounds are 15..180 seconds, 1..100 clients, and 1..20 requests/s/client')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    args.output_dir = args.output_dir.resolve()
    if args.client:
        links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
        if {link['ifname'] for link in links} != {'lo', 'veth-client'} or not args.source:
            parser.error('Traffic requires a private lab client namespace and fixed source')
        addresses = json.loads(subprocess.check_output(['ip', '-j', '-4', 'addr', 'show', 'veth-client'], text=True))
        assigned = {info['local'] for link in addresses for info in link.get('addr_info', [])}
        if not set(args.source).issubset(assigned):
            parser.error('Source must match this private client')

        async def run_all():
            return await asyncio.gather(*(generate_requests(ip, args.rate, args.seconds) for ip in args.source))

        for res in asyncio.run(run_all()):
            (args.output_dir / f'client-{res["source_ip"]}.json').write_text(json.dumps(res) + '\n')
    elif args.stage:
        if args.profile == 'all':
            parser.error('A stage needs one profile')
        run_stage(args)
    else:
        run_suite(args)


if __name__ == '__main__':
    main()
