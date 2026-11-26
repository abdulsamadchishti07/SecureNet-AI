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
