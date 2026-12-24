#!/usr/bin/env python3
"""Hub regressions for safety, batching and configuration validation."""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
_tmp = tempfile.mkdtemp(prefix="sentinel-hub-safety-")
os.environ.setdefault("SENTINEL_AGENT_KEY", "test-agent-key")
os.environ.setdefault("SENTINEL_SESSION_SECRET", "test-session-secret")
os.environ.setdefault("SENTINEL_ALLOWLIST_KEY", "test-allowlist-key")
os.environ.setdefault("SENTINEL_ADMIN_PASSWORD", "test-admin-pw")
os.environ.setdefault("SENTINEL_DB_PATH", os.path.join(_tmp, "sentinel.db"))
os.environ.setdefault("SENTINEL_DB", os.path.join(_tmp, "lineage_db.json"))
os.environ.setdefault("SENTINEL_CONFIG", str(REPO / "config" / "rules.yaml"))

sys.path.insert(0, str(REPO / "collector"))
import sentinel_hub_lineage as hub  # noqa: E402
import sentinel_auth as sa  # noqa: E402

AGENT = {"X-Sentinel-Key": "test-agent-key"}


class HubSafety(unittest.TestCase):
    def setUp(self):
        self.c = hub.app.test_client()
        r = self.c.post("/api/v1/login",
                        json={"username": "admin", "password": "test-admin-pw"})
        self.assertEqual(r.status_code, 200)
        self.h = {"X-CSRF-Token": r.get_json()["csrf"]}

    def test_batch_telemetry_is_accepted_and_stored(self):
        marker = f"BATCH_{time.time_ns()}"
        events = [
            {"type": marker, "lineage_id": 0xABC1, "pid": 111, "severity": "INFO", "action": "LOG"},
            {"type": marker, "lineage_id": 0xABC1, "pid": 112, "severity": "INFO", "action": "LOG"},
        ]
        r = self.c.post("/api/v1/telemetry", headers=AGENT, json=events)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["accepted"], 2)
        logs = self.c.get("/api/v1/telemetry", headers=AGENT).get_json()
        self.assertGreaterEqual(len([e for e in logs if e.get("type") == marker]), 2)

    def test_empty_or_wrong_batch_is_rejected(self):
        self.assertEqual(self.c.post("/api/v1/telemetry", headers=AGENT, json=[]).status_code, 400)
        self.assertEqual(self.c.post("/api/v1/telemetry", headers=AGENT, json="x").status_code, 400)

    def test_telegram_only_sends_detections(self):
        self.assertTrue(hub.telegram_should_send({"type": "EXEC_THREAT"}))
        self.assertTrue(hub.telegram_should_send({"type": "FILE_THREAT"}))
        self.assertFalse(hub.telegram_should_send({"type": "EXEC_LOG"}))
        self.assertFalse(hub.telegram_should_send({"type": "EXEC_LOG", "severity": "CRITICAL"}))
        self.assertFalse(hub.telegram_should_send(None))

    def test_session_refresh_keeps_absolute_expiry(self):
        tok = sa.session_create("admin", ttl=3600)
        old = sa.session_claims(tok)
        with mock.patch.object(sa, "SESSION_REFRESH_AFTER", 0):
            new_tok = sa.session_refresh(tok)
        self.assertIsNotNone(new_tok)
        self.assertNotEqual(new_tok, tok)
        new = sa.session_claims(new_tok)
        self.assertLessEqual(abs(new["exp"] - old["exp"]), 1)
        self.assertGreaterEqual(new["iat"], old["iat"])
        self.assertEqual(sa.csrf_for(tok), sa.csrf_for(new_tok))
        self.assertTrue(sa.csrf_verify(new_tok, sa.csrf_for(tok)))

    def test_trust_and_untrust_are_distributed(self):
        lid = "0x0000000000000C0FFEE"
        self.assertEqual(self.c.post(f"/api/v1/lineage/{lid}/trust", headers=self.h).status_code, 200)
        d = self.c.get("/api/v1/agent/commands", headers=AGENT).get_json()
        trusted = {c["lineage_id"] for c in d["commands"] if c["type"] == "trust_lineage"}
        self.assertIn("0x0000000000C0FFEE", trusted)  # normalized 16-hex in command
        self.assertEqual(self.c.post(f"/api/v1/lineage/{lid}/untrust", headers=self.h).status_code, 200)
        d = self.c.get("/api/v1/agent/commands", headers=AGENT).get_json()
        trusted = {c["lineage_id"] for c in d["commands"] if c["type"] == "trust_lineage"}
        self.assertNotIn("0x0000000000C0FFEE", trusted)

    def test_invalid_rule_document_is_rejected_without_writing(self):
        before = Path(hub.RULES_FILE).read_bytes()
        bad = self.c.post("/api/v1/rules", headers=self.h, json={"rules": [{"id": 1, "name": "x", "action": "NOPE", "severity": "LOW"}]})
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(Path(hub.RULES_FILE).read_bytes(), before)

    def test_invalid_geo_document_is_rejected(self):
        r = self.c.post("/api/v1/geo", headers=self.h, json={"ALLOW": ["USA"], "BLOCK": []})
        self.assertEqual(r.status_code, 400)

    def test_console_ships_security_headers(self):
        r = self.c.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("default-src 'self'", r.headers.get("Content-Security-Policy", ""))
        self.assertEqual(r.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r.headers.get("Referrer-Policy"), "no-referrer")


if __name__ == "__main__":
    unittest.main(verbosity=2)
