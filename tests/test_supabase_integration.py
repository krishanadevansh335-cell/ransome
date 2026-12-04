import hashlib
import hmac
import io
import json
import time

import pytest

from backend.agent_worker import process_one_ticket
from backend.app import create_app
from backend.supabase_store import SupabaseStore


class _FakeResult:
    def __init__(self, data):
        self.data = data


class _FakeTable:
    def __init__(self, db: dict, name: str):
        self.db = db
        self.name = name
        self._filters = []
        self._op = "select"
        self._payload = None

    def select(self, *_args):
        self._op = "select"
        return self

    def insert(self, row):
        self._op = "insert"
        self._payload = row
        return self

    def upsert(self, row, **_kwargs):
        self._op = "upsert"
        self._payload = row
        return self

    def update(self, row):
        self._op = "update"
        self._payload = row
        return self

    def eq(self, col, val):
        self._filters.append((col, val))
        return self

    def order(self, *_args, **_kwargs):
        return self

    def limit(self, *_args):
        return self

    def execute(self):
        rows = self.db.setdefault(self.name, [])
        if self._op == "insert":
            rows.append(dict(self._payload))
            return _FakeResult([dict(self._payload)])
        if self._op == "upsert":
            pk = "incident_id" if self.name == "incidents" else "id"
            for i, r in enumerate(rows):
                if r.get(pk) == self._payload.get(pk):
                    rows[i] = {**r, **self._payload}
                    return _FakeResult([rows[i]])
            rows.append(dict(self._payload))
            return _FakeResult([dict(self._payload)])
        if self._op == "update":
            updated = []
            for i, r in enumerate(rows):
                if all(r.get(c) == v for c, v in self._filters):
                    rows[i] = {**r, **self._payload}
                    updated.append(rows[i])
            return _FakeResult(updated)
        matched = [r for r in rows if all(r.get(c) == v for c, v in self._filters)]
        return _FakeResult(matched)


class _FakeStorageBucket:
    def __init__(self):
        self.objects = {}

    def upload(self, path, data, _opts=None):
        self.objects[path] = data
        return {"path": path}


class _FakeSupabaseClient:
    def __init__(self):
        self.db = {}
        self.buckets = {"evidence-bundles": _FakeStorageBucket(), "incident-reports": _FakeStorageBucket()}

    def table(self, name: str):
        return _FakeTable(self.db, name)

    @property
    def storage(self):
        class _S:
            def __init__(self, buckets):
                self._b = buckets

            def from_(self, name):
                return self._b[name]

        return _S(self.buckets)

    def rpc(self, fn: str, params: dict):
        class _R:
            def __init__(self, db, p):
                self.db = db
                self.p = p

            def execute(self):
                for r in self.db.get("incidents", []):
                    if r.get("status") in ("NEW", "OPEN", "INVESTIGATION_REQUIRED"):
                        r["status"] = "INVESTIGATING"
                        r["claimed_by"] = self.p["p_worker_id"]
                        return _FakeResult([dict(r)])
                return _FakeResult([])

        return _R(self.db, params)


@pytest.fixture
def supa_env(monkeypatch):
    monkeypatch.setenv("TICKET_IT_WEBHOOK_SECRET", "supa-lan-secret")
    monkeypatch.setenv("ARGUS_STRICT_HMAC", "true")
    fake_client = _FakeSupabaseClient()
    store = SupabaseStore(client=fake_client)
    monkeypatch.setattr("backend.routes.lan_routes.supabase_store", store)
    monkeypatch.setattr("backend.agent_worker.supabase_store", store)
    app = create_app()
    return app.test_client(), store, fake_client


def _sign_strict(method: str, path: str, body: bytes, nonce: str, ts: str | None = None) -> dict:
    ts = ts or str(time.time())
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"{method}\n{path}\n{ts}\n{nonce}\n{body_hash}".encode("utf-8")
    sig = hmac.new(b"supa-lan-secret", canonical, hashlib.sha256).hexdigest()
    return {"X-ARGUS-Signature": sig, "X-ARGUS-Timestamp": ts, "X-ARGUS-Nonce": nonce}


def test_supabase_continuous_incident_lifecycle(supa_env):
    client, store, fake_client = supa_env
    payload = {
        "ticket_id": 101,
        "host": "LAPTOP-A",
        "severity": "critical",
        "risk_score": 0.95,
        "classification": "CRYPTO_RANSOMWARE",
        "evidence_json": {"filesystem_events": [{"event_type": "RENAMED", "file_path": "doc1.locked"}]},
    }
    raw = json.dumps(payload).encode("utf-8")
    headers = _sign_strict("POST", "/api/lan/tickets", raw, nonce="nonce-1")

    # 1. Immediate acknowledgement
    r1 = client.post("/api/lan/tickets", data=raw, content_type="application/json", headers=headers)
    assert r1.status_code == 201
    inc_id = r1.get_json()["incident"]["incident_id"]

    # 2. Replay with same nonce -> 401
    replay = client.post("/api/lan/tickets", data=raw, content_type="application/json", headers=headers)
    assert replay.status_code == 401

    # 3. Continuous detection event attaches to same incident and bumps evidence_version
    ev_raw = json.dumps({"event_id": "EVT-2", "event_type": "FILE_DETECTION", "file_path": "doc2.locked"}).encode("utf-8")
    ev_hdrs = _sign_strict("POST", f"/api/lan/tickets/{inc_id}/events", ev_raw, nonce="nonce-2")
    r_ev = client.post(f"/api/lan/tickets/{inc_id}/events", data=ev_raw, content_type="application/json", headers=ev_hdrs)
    assert r_ev.status_code == 201
    assert store.get_incident(inc_id)["evidence_version"] == 2
    assert store.get_incident(inc_id)["status"] == "INVESTIGATION_REQUIRED"

    # 4. Worker claims atomically, runs Stage 3->4->5, logs activity + investigation_runs
    processed = process_one_ticket("worker-b-1")
    assert processed is not None
    assert processed["status"] == "AWAITING_APPROVAL"
    assert len(fake_client.db["investigation_runs"]) == 1
    assert len(fake_client.db["agent_activity"]) >= 2

    # 5. Evidence upload to private Supabase Storage with SHA-256 verification
    content = b'{"bundle": "v2"}'
    sha = hashlib.sha256(content).hexdigest()
    r_up = client.post(
        "/api/lan/evidence",
        data={"incident_id": inc_id, "sha256": sha, "file": (io.BytesIO(content), "bundle.json")},
        content_type="multipart/form-data",
    )
    assert r_up.status_code == 201
    assert f"{inc_id}/v2/bundle.json" in fake_client.buckets["evidence-bundles"].objects
