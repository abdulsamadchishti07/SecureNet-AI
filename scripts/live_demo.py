"""Interactive isolated gateway presentation with a host-local dashboard relay."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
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
from threading import Event, Thread
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError

from scripts.netns_multi_attack_lab import ROOT, command
from scripts.netns_virtual_rpi_gateway import BENIGN_CLIENT_IP, RPI_VECTORS, VirtualRpiGateway


class PresentationLab(VirtualRpiGateway):
    def __init__(self, work):
        super().__init__(work, namespace_lifetime=3600, block_seconds=900)
        self.refresh_token = None

    def api(self, path, form=None, payload=None):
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


def normal_clients(lab, stopping):
    while not stopping.is_set():
        try:
            result = subprocess.run(lab.client_cmd(['--probe', BENIGN_CLIENT_IP, '--warmup']),
                                    capture_output=True, timeout=4)
            succeeded = result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            succeeded = False
        append_record(lab.work / 'normal-traffic.jsonl', {'ip': BENIGN_CLIENT_IP, 'http_ok': succeeded})
        stopping.wait(1)


def snapshot(lab):
    state = {'stats': lab.api('/api/stats'),
             'blocks': lab.api('/api/firewall/blocked'),
             'normal_tcp_reachable': lab.reachable(BENIGN_CLIENT_IP),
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
    lab = PresentationLab(work)
    lab.env.update(SECRET_KEY=secrets.token_hex(32), SENSOR_API_TOKEN=secrets.token_hex(32),
                   ALERT_NOTIFICATIONS_ENABLED='true', ALERT_WEBHOOK_URL='http://127.0.0.1:18012/alerts')
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        with ExitStack() as stack:
            start_server(stack, notification_receiver(work))
            stack.callback(lab.close)
            lab.setup()
            # The existing harness bootstraps a disposable account. Give this
            # browser-accessible presentation its own random password.
            from backend.auth import hash_password
            from backend.database import create_database_engine, sessions_for
            from backend.models import User
            password = secrets.token_urlsafe(18)
            engine = create_database_engine(lab.env['DATABASE_URL'])
            try:
                with sessions_for(engine)() as db:
                    db.query(User).filter_by(username='rpi_admin').update({'hashed_password': hash_password(password)})
                    db.commit()
            finally:
                engine.dispose()
            tokens = lab.api('/api/auth/login', form={'username': 'rpi_admin', 'password': password})
            lab.admin_token, lab.refresh_token = tokens['access_token'], tokens['refresh_token']
            (work / 'login.txt').write_text('Username: rpi_admin\nPassword: ' + password + '\n')
            os.chmod(work / 'login.txt', 0o600)
            relay = UnixRelay(str(work / 'dashboard.sock'), Relay)
            os.chmod(work / 'dashboard.sock', 0o600)
            start_server(stack, configure_relay(relay, ('127.0.0.1', 18010), socket.AF_INET, stopping))
            normal = Thread(target=normal_clients, args=(lab, stopping), daemon=True)
            normal.start()
            stack.callback(normal.join, 5)
            stack.callback(stopping.set)
            (work / 'ready.json').write_text(json.dumps({'ready': True}))
            print(f'\nOpen http://127.0.0.1:{args.port}\nCredentials are in {work / "login.txt"}\n'
                  f'Logs and database remain in {work}\n', flush=True)

            def inspect_block(record):
                print('\nVerified forwarded block. Inspect Live Alerts Feed and Response in the dashboard.', flush=True)
                snapshot(lab)
                input('Click Request unblock in the dashboard, then press Enter. Enter alone requests unblock here. ')

            while True:
                print('\nCommands: scan, brute, dos, status, recovery, quit', flush=True)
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
    (ROOT / 'runtime').mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='live-demo-', dir=ROOT / 'runtime'))
    stopping = Event()
    child = None
    try:
        with ExitStack() as stack:
            listener = TcpRelay(('127.0.0.1', args.port), Relay)
            start_server(stack, configure_relay(listener, str(work / 'dashboard.sock'), socket.AF_UNIX, stopping))
            isolation = ['unshare', '--net'] if os.getuid() == 0 else ['unshare', '--user', '--map-root-user', '--net']
            child = subprocess.Popen([*isolation, sys.executable, '-m', 'scripts.live_demo',
                '--inside', '--parent-netns', os.readlink('/proc/self/ns/net'),
                '--work-dir', str(work), '--port', str(args.port)], cwd=ROOT, start_new_session=True)
            print(f'Preparing isolated live demo. Evidence directory {work}', flush=True)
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
