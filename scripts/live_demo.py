"""Interactive isolated gateway presentation with a host-local dashboard relay."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
from threading import Event, RLock, Thread
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError

from scripts.netns_multi_attack_lab import ROOT, command
from scripts.netns_virtual_rpi_gateway import BENIGN_CLIENT_IP, BENIGN_CLIENTS, RPI_VECTORS, VirtualRpiGateway


class PresentationLab(VirtualRpiGateway):
    def __init__(self, work, *, admin_password='RpiPrivatePass123!'):
        super().__init__(work, namespace_lifetime=3600, block_seconds=900, admin_password=admin_password)
        self.refresh_token = None
        self.api_lock = RLock()
        self.log_mode = 'a'

    def api(self, path, form=None, payload=None):
        with self.api_lock:
            try:
                return super().api(path, form=form, payload=payload)
            except HTTPError as exc:
                if exc.code != 401 or self.refresh_token is None or path.startswith('/api/auth/'):
                    raise
            tokens = super().api('/api/auth/refresh', payload={'refresh_token': self.refresh_token})
            self.admin_token, self.refresh_token = tokens['access_token'], tokens['refresh_token']
            return super().api(path, form=form, payload=payload)


def append_record(path, record):
    with path.open('a') as stream:
        stream.write(json.dumps({'recorded_at': datetime.now(timezone.utc).isoformat(), **record}) + '\n')


class Relay(socketserver.BaseRequestHandler):
    """Carry HTTP and upgraded WebSocket bytes across the namespace boundary."""

    def handle(self):
        with socket.socket(self.server.target_family, socket.SOCK_STREAM) as upstream:
            upstream.settimeout(3)
            try:
                upstream.connect(self.server.target)
                upstream.settimeout(2)
                self.request.settimeout(2)
                while not self.server.stopping.is_set():
                    readable, _, _ = select.select((self.request, upstream), (), (), 0.5)
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        destination = upstream if source is self.request else self.request
                        destination.sendall(data)
            except OSError:
                return


class TcpRelay(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class UnixRelay(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


def start_server(stack, server):
    stack.callback(server.server_close)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stack.callback(thread.join, 3)
    stack.callback(server.shutdown)
    return server


def configure_relay(server, target, family, stopping):
    server.target, server.target_family, server.stopping = target, family, stopping
    return server


def notification_receiver(work, address=('127.0.0.1', 18012)):
    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get('Content-Length', '0'))
            if self.path != '/alerts' or not 0 < length <= 65536:
                self.send_error(400)
                return
            try:
                payload = json.loads(self.rfile.read(length))
            except (ValueError, UnicodeError):
                self.send_error(400)
                return
            append_record(work / 'notifications.jsonl', {'notification': payload})
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer(address, Receiver)


def load_or_create_auth_state(work):
    """Persist signing keys, sensor token, and admin password across demo_live restarts."""
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    auth_path = work / 'auth_state.json'
    if auth_path.exists():
        auth = json.loads(auth_path.read_text())
    else:
        # Older sessions have a login file and database, but no saved signing keys.
        login_path = work / 'login.txt'
        previous_login = dict(line.split(': ', 1) for line in login_path.read_text().splitlines()) if login_path.exists() else {}
        auth = {
            'secret_key': secrets.token_hex(32),
            'sensor_api_token': secrets.token_hex(32),
            'admin_password': previous_login.get('Password') or secrets.token_urlsafe(18),
        }
        temporary = work / 'auth_state.tmp'
        temporary.write_text(json.dumps(auth, indent=2) + '\n')
        os.chmod(temporary, 0o600)
        temporary.replace(auth_path)
    login_path = work / 'login.txt'
    login_path.write_text('Username: rpi_admin\nPassword: ' + auth['admin_password'] + '\n')
    os.chmod(login_path, 0o600)
    return auth


def select_state_directory(args):
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    pointer = runtime / 'live-demo-current.json'
    if args.state_dir is not None:
        return args.state_dir.resolve()
    if args.new_session:
        work = Path(tempfile.mkdtemp(prefix='live-demo-', dir=runtime))
    elif pointer.exists():
        work = Path(json.loads(pointer.read_text())['directory'])
    elif (runtime / 'live-demo' / 'lab.sqlite3').exists():
        work = runtime / 'live-demo'
    else:
        previous = [path.parent for path in runtime.glob('live-demo-*/lab.sqlite3')
                    if (path.parent / 'login.txt').is_file()]
        work = max(previous, key=lambda path: (path / 'lab.sqlite3').stat().st_mtime) if previous else runtime / 'live-demo'
    work = work.resolve()
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = pointer.with_suffix('.tmp')
    temporary.write_text(json.dumps({'directory': str(work)}) + '\n')
    temporary.replace(pointer)
    return work


def normal_clients(lab, stopping):
    while not stopping.is_set():
        for name, ip in BENIGN_CLIENTS:
            if stopping.is_set():
                break
            try:
                result = subprocess.run(lab.client_cmd(['--probe', ip, '--warmup'], ip=ip),
                                        capture_output=True, timeout=4)
                succeeded = result.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                succeeded = False
            append_record(lab.work / 'normal-traffic.jsonl', {'host': name, 'ip': ip, 'http_ok': succeeded})
        stopping.wait(1)


def snapshot(lab):
    state = {'stats': lab.api('/api/stats'),
             'blocks': lab.api('/api/firewall/blocked'),
             'normal_tcp_reachable': {name: lab.reachable(ip) for name, ip in BENIGN_CLIENTS},
             'firewall': command(['nft', 'list', 'table', 'ip', 'securenet']).stdout}
    append_record(lab.work / 'checks.jsonl', state)
    print(json.dumps(state, indent=2), flush=True)


def run_inside(args):
    interfaces = json.loads(command(['ip', '-j', 'link', 'show']).stdout)
    if (not args.parent_netns or os.readlink('/proc/self/ns/net') == args.parent_netns
            or {link['ifname'] for link in interfaces} != {'lo'}):
        raise RuntimeError('Presentation requires a fresh isolated gateway namespace')
    work = args.work_dir
    stopping = Event()
    auth = load_or_create_auth_state(work)
    lab = PresentationLab(work, admin_password=auth['admin_password'])
    lab.env.update(SECRET_KEY=auth['secret_key'], SENSOR_API_TOKEN=auth['sensor_api_token'],
                   ALERT_NOTIFICATIONS_ENABLED='true', ALERT_WEBHOOK_URL='http://127.0.0.1:18012/alerts')
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        with ExitStack() as stack:
            start_server(stack, notification_receiver(work))
            stack.callback(lab.close)
            lab.setup()
            tokens = lab.api('/api/auth/login', form={'username': 'rpi_admin', 'password': auth['admin_password']})
            lab.admin_token, lab.refresh_token = tokens['access_token'], tokens['refresh_token']
            relay = UnixRelay(str(work / 'dashboard.sock'), Relay)
            os.chmod(work / 'dashboard.sock', 0o600)
            start_server(stack, configure_relay(relay, ('127.0.0.1', 18010), socket.AF_INET, stopping))
            normal = Thread(target=normal_clients, args=(lab, stopping), daemon=True)
            normal.start()
            stack.callback(normal.join, 5)
            stack.callback(stopping.set)
            (work / 'ready.json').write_text(json.dumps({'ready': True}))
            print(f'\nOpen http://127.0.0.1:{args.port}\nCredentials are in {work / "login.txt"}\n'
                  f'Persistent logs and database in {work}\n', flush=True)

            def inspect_block(record):
                print('\nVerified forwarded block(s). Inspect Live Alerts Feed and Response in the dashboard.', flush=True)
                snapshot(lab)
                input('Click Request unblock in the dashboard, then press Enter. Enter alone requests unblock here. ')

            while True:
                print('\nCommands: scan, brute, dos, all, status, recovery, quit', flush=True)
                choice = input('demo> ').strip().lower()
                if choice in ('quit', 'q'):
                    break
                if choice == 'status':
                    snapshot(lab)
                elif choice == 'recovery':
                    result = lab.verify_recovery()
                    append_record(work / 'results.jsonl', {'recovery': result})
                    print(json.dumps(result, indent=2), flush=True)
                    break  # Recovery intentionally stops the sensor.
                elif choice == 'all':
                    result = lab.run_simultaneous_vectors(18, before_unblock=inspect_block)
                    append_record(work / 'results.jsonl', {'simultaneous_all': result})
                    print(json.dumps(result, indent=2), flush=True)
                elif choice in ('scan', 'brute', 'dos'):
                    vector = {'scan': 'PORTSCAN', 'brute': 'BRUTE_FORCE', 'dos': 'DOS'}[choice]
                    ip = dict(RPI_VECTORS)[vector]
                    result = lab.run_vector(vector, ip, 10, before_unblock=inspect_block)
                    append_record(work / 'results.jsonl', result)
                    print(json.dumps(result, indent=2), flush=True)
                else:
                    print('Choose one of the listed commands.', flush=True)
    finally:
        stopping.set()
        (work / 'ready.json').unlink(missing_ok=True)


def run_host(args):
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    for utility in ('nft', 'ip', 'ping', 'nsenter', 'unshare', 'readlink', 'sysctl', 'curl', 'hydra'):
        if not shutil.which(utility):
            raise RuntimeError(f'Missing required utility {utility}')
    if not (ROOT / 'frontend/dist/index.html').is_file():
        raise RuntimeError('Build the dashboard with npm --prefix frontend run build')
    work = select_state_directory(args)
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    stopping = Event()
    child = None
    try:
        with ExitStack() as stack:
            lock = stack.enter_context((work / 'presentation.lock').open('a'))
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError('This demo session is already running. Choose another state directory.') from exc
            socket_path = work / 'dashboard.sock'
            if socket_path.exists():
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                    probe.settimeout(0.5)
                    try:
                        probe.connect(str(socket_path))
                    except ConnectionRefusedError:
                        socket_path.unlink()
                    else:
                        raise RuntimeError('An existing presentation is using this session directory')
            (work / 'ready.json').unlink(missing_ok=True)
            listener = TcpRelay(('127.0.0.1', args.port), Relay)
            start_server(stack, configure_relay(listener, str(work / 'dashboard.sock'), socket.AF_UNIX, stopping))
            isolation = ['unshare', '--net'] if os.getuid() == 0 else ['unshare', '--user', '--map-root-user', '--net']
            child = subprocess.Popen([*isolation, sys.executable, '-m', 'scripts.live_demo',
                '--inside', '--parent-netns', os.readlink('/proc/self/ns/net'),
                '--work-dir', str(work), '--port', str(args.port)], cwd=ROOT, start_new_session=True,
                pass_fds=(lock.fileno(),))
            print(f'Preparing isolated multi-lab router demo. Persistent state directory: {work}', flush=True)
            while child.poll() is None:
                time.sleep(0.2)
            if child.returncode:
                raise RuntimeError(f'Presentation exited with status {child.returncode}. Evidence is in {work}')
    finally:
        stopping.set()
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=20)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8011, help='Host loopback dashboard port (default 8011)')
    history = parser.add_mutually_exclusive_group()
    history.add_argument('--state-dir', type=Path,
                         help='Reopen a specific demo directory, including an older live-demo-* session')
    history.add_argument('--new-session', action='store_true',
                         help='Create and select a new history, retaining previous session files')
    parser.add_argument('--inside', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--parent-netns', help=argparse.SUPPRESS)
    parser.add_argument('--work-dir', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error('--port must be between 1024 and 65535')
    os.umask(0o077)
    os.chdir(ROOT)
    try:
        if args.inside:
            if args.work_dir is None:
                parser.error('Missing private working directory')
            run_inside(args)
        else:
            run_host(args)
    except (KeyboardInterrupt, EOFError):
        print('\nDemo stopped. Evidence files have been retained.', flush=True)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'Demo failed: {exc}', file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == '__main__':
    main()
