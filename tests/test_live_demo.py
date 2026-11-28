"""Presentation relay delivery and namespace admission boundaries."""

from contextlib import ExitStack
import json
import socket
from threading import Event
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, ProxyHandler, build_opener

import pytest

from scripts import live_demo


def test_browser_relay_delivers_and_records_local_notification(tmp_path):
    stopping = Event()
    with ExitStack() as stack:
        receiver = live_demo.notification_receiver(tmp_path, ('127.0.0.1', 0))
        live_demo.start_server(stack, receiver)
        # Exercise both relay directions across real Unix and TCP sockets.
        unix = live_demo.UnixRelay(str(tmp_path / 'dashboard.sock'), live_demo.Relay)
        live_demo.start_server(stack, live_demo.configure_relay(
            unix, receiver.server_address, socket.AF_INET, stopping))
        tcp = live_demo.TcpRelay(('127.0.0.1', 0), live_demo.Relay)
        live_demo.start_server(stack, live_demo.configure_relay(
            tcp, str(tmp_path / 'dashboard.sock'), socket.AF_UNIX, stopping))
        stack.callback(stopping.set)
        url = f'http://127.0.0.1:{tcp.server_address[1]}/alerts'
        opener = build_opener(ProxyHandler({}))
        payload = {'type': 'threat_block', 'ip': '192.0.2.10'}
        with opener.open(Request(url, data=json.dumps(payload).encode()), timeout=3) as reply:
            assert reply.status == 204
        rows = (tmp_path / 'notifications.jsonl').read_text().splitlines()
        assert len(rows) == 1 and json.loads(rows[0])['notification'] == payload
        with pytest.raises(HTTPError) as error:
            opener.open(Request(url, data=b'malformed-json'), timeout=3)
        assert error.value.code == 400
        assert (tmp_path / 'notifications.jsonl').read_text().splitlines() == rows


def test_presentation_refuses_nonisolated_network_before_setup(monkeypatch, tmp_path):
    monkeypatch.setattr(live_demo, 'command', lambda args: SimpleNamespace(
        stdout=json.dumps([{'ifname': 'lo'}, {'ifname': 'eth0'}])))
    monkeypatch.setattr(live_demo.os, 'readlink', lambda path: 'net:[private]')
    monkeypatch.setattr(live_demo, 'PresentationLab', lambda *args, **kwargs: pytest.fail('Unsafe lab setup'))
    args = SimpleNamespace(parent_netns='net:[host]', work_dir=tmp_path, port=8011)
    with pytest.raises(RuntimeError, match='fresh isolated'):
        live_demo.run_inside(args)


def test_presentation_refreshes_its_api_session_after_access_expiry(
        backend_runtime, admin_headers, monkeypatch, tmp_path):
    from datetime import timedelta
    from backend.auth import create_access_token
    from backend.models import User

    client = backend_runtime.client
    signed_in = client.post('/api/auth/login', data={'username': 'review_admin', 'password': 'ReviewPassword123!'})
    assert signed_in.status_code == 200
    with backend_runtime.sessions() as db:
        user_id = db.query(User.id).scalar()
    lab = live_demo.PresentationLab(tmp_path)
    lab.admin_token = create_access_token({'sub': str(user_id)}, timedelta(seconds=-1), backend_runtime.config)
    lab.refresh_token = signed_in.json()['refresh_token']
    previous_refresh = lab.refresh_token

    def through_private_api(self, path, form=None, payload=None):
        headers = {'Authorization': 'Bearer ' + self.admin_token}
        if form is not None:
            response = client.post(path, data=form, headers=headers)
        elif payload is not None:
            response = client.post(path, json=payload, headers=headers)
        else:
            response = client.get(path, headers=headers)
        if response.status_code >= 400:
            raise HTTPError(path, response.status_code, 'Private API rejection', {}, None)
        return response.json()

    monkeypatch.setattr(live_demo.VirtualRpiGateway, 'api', through_private_api)
    assert lab.api('/api/stats')['total_events'] == 0
    assert lab.refresh_token != previous_refresh
    assert client.post('/api/auth/refresh', json={'refresh_token': previous_refresh}).status_code == 401


def test_persistent_auth_and_sqlite_logs_survive_demo_restart(tmp_path):
    from datetime import datetime, timezone
    from backend.database import create_database_engine, init_db, sessions_for
    from backend.manage import bootstrap_admin
    from backend.models import Alert, User

    state_dir = tmp_path / 'live-demo'
    first_auth = live_demo.load_or_create_auth_state(state_dir)
    first_login = (state_dir / 'login.txt').read_text()

    engine = create_database_engine('sqlite:///' + str(state_dir / 'lab.sqlite3'))
    try:
        init_db(engine)
        bootstrap_admin(engine, 'rpi_admin', 'rpi@example.com', first_auth['admin_password'])
        with sessions_for(engine)() as db:
            db.add(Alert(
                event_id='11111111-1111-4111-8111-111111111111',
                observed_at=datetime.now(timezone.utc),
                sensor_id='sensor-multi-lab',
                src_ip='192.168.10.20', dst_ip='10.220.0.10',
                src_port=45000, dst_port=8080, protocol=6,
                label='PORTSCAN', confidence=0.99,
                decision_action='candidate', decision_reason='repeated_high_score_flows',
                model_run='unified_v1', model_sha256='0' * 64,
                features={}, payload={},
            ))
            db.commit()
    finally:
        engine.dispose()

    # Simulate restarting ./scripts/demo_live.sh on the same persistent directory.
    second_auth = live_demo.load_or_create_auth_state(state_dir)
    assert second_auth == first_auth
    assert (state_dir / 'login.txt').read_text() == first_login

    engine2 = create_database_engine('sqlite:///' + str(state_dir / 'lab.sqlite3'))
    try:
        init_db(engine2)
        with sessions_for(engine2)() as db:
            has_user = db.query(User).first() is not None
            assert has_user is True
            assert db.query(Alert).count() == 1
    finally:
        engine2.dispose()


def test_default_session_reopens_selected_legacy_history(monkeypatch, tmp_path):
    monkeypatch.setattr(live_demo, 'ROOT', tmp_path)
    history = tmp_path / 'runtime' / 'live-demo-previous'
    history.mkdir(parents=True)
    (history / 'lab.sqlite3').touch()
    (history / 'login.txt').write_text('Username: rpi_admin\nPassword: LegacyDemoPassword123!\n')
    args = SimpleNamespace(state_dir=None, new_session=False)
    assert live_demo.select_state_directory(args) == history
    later = tmp_path / 'runtime' / 'live-demo-later'
    later.mkdir()
    (later / 'lab.sqlite3').touch()
    (later / 'login.txt').touch()
    assert live_demo.select_state_directory(args) == history
    auth = live_demo.load_or_create_auth_state(history)
    assert auth['admin_password'] == 'LegacyDemoPassword123!'
    assert (history / 'lab.sqlite3').is_file()
    assert live_demo.load_or_create_auth_state(history) == auth


def test_duplicate_session_cannot_remove_live_state(monkeypatch, tmp_path):
    import fcntl

    monkeypatch.setattr(live_demo.signal, 'signal', lambda *args: None)
    monkeypatch.setattr(live_demo.shutil, 'which', lambda name: '/test/' + name)
    monkeypatch.setattr(live_demo, 'ROOT', tmp_path)
    build = tmp_path / 'frontend' / 'dist'
    build.mkdir(parents=True)
    (build / 'index.html').touch()
    state = tmp_path / 'session'
    state.mkdir()
    for name in ('ready.json', 'outbox.sqlite3.lock', 'helper.sock'):
        (state / name).write_text('existing live state')
    monkeypatch.setattr(live_demo, 'select_state_directory', lambda args: state)
    with (state / 'presentation.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(RuntimeError, match='already running'):
            live_demo.run_host(SimpleNamespace(port=8012))
    for name in ('ready.json', 'outbox.sqlite3.lock', 'helper.sock'):
        assert (state / name).read_text() == 'existing live state'


def test_presentation_appends_process_logs_across_restarts(tmp_path):
    import sys

    for text in ('first start', 'second start'):
        lab = live_demo.PresentationLab(tmp_path)
        try:
            child = lab.launch([sys.executable, '-c', f'print({text!r})'], 'process')
            assert child.wait(timeout=5) == 0
        finally:
            lab.close()
    assert (tmp_path / 'process.log').read_text().splitlines() == ['first start', 'second start']
