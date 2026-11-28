"""Durable FIFO HTTP outbox. Credentials are never stored in its database."""

import argparse
from contextlib import contextmanager
import fcntl
import http.client
import json
import os
from pathlib import Path
import sqlite3
from threading import Event, Lock, Thread
import time
import urllib.parse


class DeliveryError(Exception):
    def __init__(self, message, retryable=True):
        super().__init__(message)
        self.retryable = retryable


class ApiTransport:
    """Keep-alive HTTP(S) client with redirect rejection and bounded responses."""

    def __init__(self, base_url, token, sensor_id):
        parsed = urllib.parse.urlsplit(base_url)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("API URL must be HTTP(S), without embedded credentials/query/fragment")
        if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("Use HTTPS for sensors connecting beyond loopback")
        if not token or len(token.encode()) < 32 or not sensor_id:
            raise ValueError("API forwarding requires SENSOR_API_TOKEN (32+ bytes) and SENSOR_ID")
        self.base_url, self.token, self.sensor_id = base_url.rstrip("/"), token, sensor_id
        self._scheme, self._host = parsed.scheme, parsed.hostname
        self._port = parsed.port or (443 if self._scheme == "https" else 80)
        self._base_path = parsed.path.rstrip("/")
        self._conn = None
        self._lock = Lock()

    def _connection(self):
        if self._conn is None:
            cls = http.client.HTTPSConnection if self._scheme == "https" else http.client.HTTPConnection
            self._conn = cls(self._host, self._port, timeout=2)
        return self._conn

    def _reset_connection(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def close(self):
        with self._lock:
            self._reset_connection()

    def request(self, path, payload=None):
        body = None if payload is None else json.dumps(payload, allow_nan=False).encode()
        headers = {"X-Sensor-Token": self.token, "X-Sensor-ID": self.sensor_id, "Connection": "keep-alive"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        method = "GET" if body is None else "POST"
        target = self._base_path + path
        with self._lock:
            for attempt in range(2):
                try:
                    conn = self._connection()
                    conn.request(method, target, body=body, headers=headers)
                    resp = conn.getresponse()
                    data = resp.read(1_048_577)
                except (http.client.HTTPException, TimeoutError, OSError) as exc:
                    self._reset_connection()
                    if attempt == 0:
                        continue
                    raise DeliveryError(type(exc).__name__) from exc
                if resp.getheader("Connection", "").lower() == "close":
                    self._reset_connection()
                if 300 <= resp.status < 400:
                    raise DeliveryError(f"HTTP {resp.status}", retryable=False)
                if resp.status >= 400:
                    raise DeliveryError(f"HTTP {resp.status}", resp.status in (408, 429) or resp.status >= 500)
                if len(data) > 1_048_576:
                    raise DeliveryError("Oversized API response", retryable=False)
                try:
                    return json.loads(data) if data else {}
                except ValueError as exc:
                    raise DeliveryError(type(exc).__name__) from exc


class Outbox:
    def __init__(self, path, namespace, capacity=100000, clock=time.time):
        self.path, self.capacity, self.clock = Path(path), capacity, clock
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = open(str(self.path) + ".lock", "a")
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._lock.close()
            raise RuntimeError("Another sensor process owns this outbox")
        descriptor = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(descriptor)
        self._db_lock = Lock()
        self._db = sqlite3.connect(self.path, timeout=2, check_same_thread=False)
        try:
            with self.connect() as db:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA synchronous=NORMAL")
                db.execute("PRAGMA busy_timeout=2000")
                db.execute("CREATE TABLE IF NOT EXISTS metadata (id INTEGER PRIMARY KEY, namespace TEXT NOT NULL)")
                existing = db.execute("SELECT namespace FROM metadata WHERE id=1").fetchone()
                if existing and existing[0] != namespace:
                    raise ValueError("An outbox cannot be reused for a different API or sensor")
                db.execute("INSERT OR IGNORE INTO metadata VALUES (1, ?)", (namespace,))
                db.execute("""CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY, path TEXT NOT NULL, payload TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'PENDING', attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt REAL NOT NULL DEFAULT 0, last_error TEXT, created_at REAL NOT NULL)""")
        except Exception:
            self.close()
            raise

    @contextmanager
    def connect(self):
        with self._db_lock:
            if self._db is None:
                db = sqlite3.connect(self.path, timeout=2)
                try:
                    with db:
                        yield db
                finally:
                    db.close()
            else:
                with self._db:
                    yield self._db

    def contains(self, message_id):
        with self.connect() as db:
            return db.execute("SELECT 1 FROM messages WHERE id=?", (message_id,)).fetchone() is not None

    def enqueue(self, message_id, path, payload):
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
        with self.connect() as db:
            existing = db.execute("SELECT path,payload FROM messages WHERE id=?", (message_id,)).fetchone()
            if existing:
                if existing != (path, serialized):
                    raise ValueError("Outbox message identity reused with a different payload")
                return
            if db.execute("SELECT count(*) FROM messages").fetchone()[0] >= self.capacity:
                raise RuntimeError("Durable outbox capacity reached; accepted event was retained in JSONL")
            db.execute("INSERT INTO messages(id,path,payload,created_at) VALUES(?,?,?,?)",
                       (message_id, path, serialized, self.clock()))

    def next_message(self):
        with self.connect() as db:
            row = db.execute("SELECT id,path,payload,attempts,next_attempt FROM messages WHERE state='PENDING' ORDER BY created_at,rowid LIMIT 1").fetchone()
        return row if row and row[4] <= self.clock() else None

    def next_batch(self, limit=50):
        now = self.clock()
        with self.connect() as db:
            rows = db.execute(
                "SELECT id,path,payload,attempts,next_attempt FROM messages "
                "WHERE state='PENDING' ORDER BY created_at,rowid LIMIT ?",
                (limit,),
            ).fetchall()
        if not rows or rows[0][4] > now:
            return []
        if rows[0][1] != "/api/alerts/ingest":
            return [rows[0]]
        batch = []
        for row in rows:
            if row[1] != "/api/alerts/ingest" or row[4] > now:
                break
            batch.append(row)
        return batch

    def delivered(self, message_id):
        with self.connect() as db:
            db.execute("DELETE FROM messages WHERE id=?", (message_id,))

    def delivered_batch(self, message_ids):
        with self.connect() as db:
            db.executemany("DELETE FROM messages WHERE id=?", [(mid,) for mid in message_ids])

    def failed(self, message_id, error):
        self.failed_batch((message_id,), error)

    def failed_batch(self, message_ids, error):
        now = self.clock()
        with self.connect() as db:
            for message_id in message_ids:
                row = db.execute("SELECT attempts FROM messages WHERE id=?", (message_id,)).fetchone()
                if row is None:
                    continue
                attempts = row[0] + 1
                state = "FAILED" if attempts >= 8 or not error.retryable else "PENDING"
                db.execute("UPDATE messages SET attempts=?,state=?,next_attempt=?,last_error=? WHERE id=?",
                           (attempts, state, now + min(60, 2 ** attempts), str(error), message_id))

    def retry_failed(self):
        with self.connect() as db:
            db.execute("UPDATE messages SET state='PENDING',attempts=0,next_attempt=0 WHERE state='FAILED'")

    def stats(self):
        with self.connect() as db:
            counts = dict(db.execute("SELECT state,count(*) FROM messages GROUP BY state"))
        return {"pending": counts.get("PENDING", 0), "failed": counts.get("FAILED", 0)}

    def close(self):
        with self._db_lock:
            if self._db is not None:
                self._db.close()
                self._db = None
        self._lock.close()


class ApiSender:
    def __init__(self, outbox, transport, on_commands, *, mode):
        self.outbox, self.transport, self.on_commands = outbox, transport, on_commands
        self.commands_path = "/api/sensor/commands?" + urllib.parse.urlencode({"mode": mode})
        self.stop = Event()
        self.forwarded = self.failed = self.poll_failed = 0
        self._supports_batch = True
        self._error = None
        self.thread = Thread(target=self._run, name="securenet-api-sender", daemon=True)

    def start(self):
        self.thread.start()

    def _run(self):
        next_poll = 0
        try:
            while not self.stop.is_set():
                if self._supports_batch:
                    batch = self.outbox.next_batch(50)
                else:
                    msg = self.outbox.next_message()
                    batch = [msg] if msg else []
                if len(batch) > 1:
                    message_ids = [row[0] for row in batch]
                    try:
                        payloads = [json.loads(row[2]) for row in batch]
                        acknowledgement = self.transport.request("/api/alerts/ingest-batch", {"events": payloads})
                        self._validate_batch_ack(payloads, acknowledgement)
                    except DeliveryError as exc:
                        if str(exc) in ("HTTP 404", "HTTP 405"):
                            self._supports_batch = False
                            batch = [batch[0]]
                        else:
                            self.outbox.failed_batch(message_ids, exc)
                            self.failed += len(message_ids)
                    else:
                        self.outbox.delivered_batch(message_ids)
                        self.forwarded += len(message_ids)
                if len(batch) == 1:
                    message_id, path, body, *_ = batch[0]
                    try:
                        payload = json.loads(body)
                        acknowledgement = self.transport.request(path, payload)
                        self._validate_ack(path, payload, acknowledgement)
                    except DeliveryError as exc:
                        self.outbox.failed(message_id, exc)
                        self.failed += 1
                    else:
                        self.outbox.delivered(message_id)
                        self.forwarded += 1
                if time.monotonic() >= next_poll:
                    try:
                        commands = self.transport.request(self.commands_path)
                        self.on_commands(commands)
                    except (DeliveryError, ValueError, TypeError):
                        self.poll_failed += 1
                    next_poll = time.monotonic() + 1
                if not batch:
                    self.stop.wait(0.05)
        except Exception as exc:
            self._error = exc

    @staticmethod
    def _validate_batch_ack(payloads, response):
        results = response.get("results") if isinstance(response, dict) else None
        if not isinstance(results, list) or len(results) != len(payloads):
            raise DeliveryError("Batch acknowledgement length/type mismatch", retryable=False)
        for payload, item in zip(payloads, results):
            if (not isinstance(item, dict) or item.get("event_id") != payload["event"]["event_id"]
                    or item.get("status") not in ("ingested", "already_ingested")):
                raise DeliveryError("Batch acknowledgement identity/status mismatch", retryable=False)

    @staticmethod
    def _validate_ack(path, payload, response):
        if not isinstance(response, dict):
            raise DeliveryError("Invalid acknowledgement", retryable=False)
        if path == "/api/alerts/ingest":
            valid = (response.get("event_id") == payload["event"]["event_id"]
                     and response.get("status") in ("ingested", "already_ingested"))
        elif path == "/api/sensor/firewall-events":
            valid = response.get("action_id") == payload["action_id"] and response.get("status") == "recorded"
        elif path == "/api/sensor/reconcile":
            valid = response.get("status") == "reconciled"
        else:
            valid = (response.get("command_id") == path.split("/")[-2]
                     and response.get("status") == "ACKNOWLEDGED")
        if not valid:
            raise DeliveryError("Acknowledgement identity/status mismatch", retryable=False)

    def close(self):
        deadline = time.monotonic() + 2.5
        while self.outbox.stats()["pending"] and time.monotonic() < deadline and self.thread.is_alive():
            self.stop.wait(0.05)
        self.stop.set()
        self.thread.join(timeout=2.5)
        close_transport = getattr(self.transport, "close", None)
        if callable(close_transport):
            close_transport()
        if self.thread.is_alive():
            raise RuntimeError("API sender did not stop; messages remain in the durable outbox")
        if self._error:
            raise RuntimeError("API sender failed; messages remain in the durable outbox") from self._error


def main():
    parser = argparse.ArgumentParser(description="Inspect or retry retained outbox messages while the sensor is stopped")
    parser.add_argument("operation", choices=("status", "retry"))
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    if not args.path.is_file():
        parser.error("Outbox does not exist")
    with sqlite3.connect(args.path) as db:
        namespace = db.execute("SELECT namespace FROM metadata WHERE id=1").fetchone()[0]
    outbox = Outbox(args.path, namespace)
    try:
        if args.operation == "retry":
            outbox.retry_failed()
        print(json.dumps(outbox.stats()))
    finally:
        outbox.close()


if __name__ == "__main__":
    main()
