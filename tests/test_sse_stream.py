#!/usr/bin/env python3
"""Unit tests for /api/v1/stream SSE wakeup and keepalive heartbeats."""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="sentinel-sse-test-")
os.environ.setdefault("SENTINEL_AGENT_KEY", "test-agent-key")
os.environ.setdefault("SENTINEL_SESSION_SECRET", "test-session-secret")
os.environ.setdefault("SENTINEL_ALLOWLIST_KEY", "test-allowlist-key")
os.environ.setdefault("SENTINEL_ADMIN_PASSWORD", "test-admin-pw")
os.environ.setdefault("SENTINEL_DB_PATH", os.path.join(_tmp, "sentinel.db"))
os.environ.setdefault("SENTINEL_DB", os.path.join(_tmp, "lineage_db.json"))
os.environ.setdefault("SENTINEL_CONFIG",
                      str(Path(__file__).resolve().parent.parent / "config" / "rules.yaml"))

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "collector"))

import sentinel_hub_lineage as hub  # noqa: E402
import state as state_mod  # noqa: E402


def _decode(chunk):
    return chunk.decode("utf-8") if isinstance(chunk, bytes) else chunk


class TestSSEStream(unittest.TestCase):
    def setUp(self):
        self._orig_state = hub.STATE
        self._orig_keepalive = hub.STREAM_KEEPALIVE_SECONDS
        hub.STATE = state_mod.InMemoryState()
        self.client = hub.app.test_client()
        r = self.client.post("/api/v1/login",
                             json={"username": "admin", "password": "test-admin-pw"})
        self.assertEqual(r.status_code, 200)

    def tearDown(self):
        hub.STATE = self._orig_state
        hub.STREAM_KEEPALIVE_SECONDS = self._orig_keepalive

    def test_stream_delivers_backlog_and_wakes_on_append(self):
        hub.STREAM_KEEPALIVE_SECONDS = 5.0
        hub.STATE.append_telemetry({"type": "INIT_EVT", "lineage_id": 0x1234})

        resp = self.client.get("/api/v1/stream", buffered=False)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "text/event-stream")
        gen = iter(resp.response)
        try:
            first = _decode(next(gen))
            self.assertTrue(first.startswith("data: "))
            payload = json.loads(first[len("data: "):].strip())
            self.assertEqual(payload["type"], "INIT_EVT")
            self.assertEqual(payload["lineage_id"], "0x0000000000001234")

            def push_later():
                time.sleep(0.05)
                hub.STATE.append_telemetry({"type": "LIVE_EVT", "lineage_id": 0x5678})

            t = threading.Thread(target=push_later, daemon=True)
            t.start()
            t0 = time.monotonic()
            second = _decode(next(gen))
            elapsed = time.monotonic() - t0
            t.join(timeout=1.0)

            self.assertLess(elapsed, 1.0)
            self.assertTrue(second.startswith("data: "))
            payload2 = json.loads(second[len("data: "):].strip())
            self.assertEqual(payload2["type"], "LIVE_EVT")
        finally:
            resp.close()

    def test_stream_emits_keepalive_on_timeout_then_delivers_event(self):
        hub.STREAM_KEEPALIVE_SECONDS = 0.05

        resp = self.client.get("/api/v1/stream", buffered=False)
        self.assertEqual(resp.status_code, 200)
        gen = iter(resp.response)
        try:
            hb1 = _decode(next(gen))
            self.assertEqual(hb1, ": keepalive\n\n")

            hb2 = _decode(next(gen))
            self.assertEqual(hb2, ": keepalive\n\n")

            def push_later():
                time.sleep(0.02)
                hub.STATE.append_telemetry({"type": "AFTER_KEEPALIVE"})

            t = threading.Thread(target=push_later, daemon=True)
            t.start()
            evt_chunk = _decode(next(gen))
            t.join(timeout=1.0)

            self.assertTrue(evt_chunk.startswith("data: "))
            payload = json.loads(evt_chunk[len("data: "):].strip())
            self.assertEqual(payload["type"], "AFTER_KEEPALIVE")
        finally:
            resp.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
