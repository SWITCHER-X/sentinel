#!/usr/bin/env python3
"""RBAC, session management, password change and TOTP login flows."""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
_tmp = tempfile.mkdtemp(prefix="sentinel-auth-rbac-")
os.environ.setdefault("SENTINEL_AGENT_KEY", "test-agent-key")
os.environ.setdefault("SENTINEL_SESSION_SECRET", "test-session-secret")
os.environ.setdefault("SENTINEL_ALLOWLIST_KEY", "test-allowlist-key")
os.environ.setdefault("SENTINEL_ADMIN_PASSWORD", "test-admin-pw")
os.environ.setdefault("SENTINEL_DB_PATH", os.path.join(_tmp, "sentinel.db"))
os.environ.setdefault("SENTINEL_DB", os.path.join(_tmp, "lineage_db.json"))
os.environ.setdefault("SENTINEL_CONFIG", str(REPO / "config" / "rules.yaml"))
os.environ.setdefault("SENTINEL_REPORTS_DIR", os.path.join(_tmp, "reports"))

sys.path.insert(0, str(REPO / "collector"))
import sentinel_hub_lineage as hub  # noqa: E402
import sentinel_auth as sa  # noqa: E402

ADMIN_PW = os.getenv("SENTINEL_ADMIN_PASSWORD", "test-admin-pw")
USER_PW = "user-password-1234"


class AuthRbac(unittest.TestCase):
    def setUp(self):
        self.c = hub.app.test_client()
        r = self.c.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.h = {"X-CSRF-Token": r.get_json()["csrf"]}
        self.created = []

    def tearDown(self):
        for username in self.created:
            try:
                self.c.delete(f"/api/v1/users/{username}", headers=self.h)
            except Exception:
                pass

    def _create(self, username, role):
        r = self.c.post("/api/v1/users", headers=self.h,
                        json={"username": username, "password": USER_PW, "role": role})
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        self.created.append(username)
        return r.get_json()["user"]

    def _login(self, username, password=USER_PW):
        c = hub.app.test_client()
        r = c.post("/api/v1/login", json={"username": username, "password": password})
        return c, r

    def test_roles_are_enforced(self):
        ns = str(time.time_ns())[-7:]
        viewer = f"viewer_{ns}"
        operator = f"operator_{ns}"
        self._create(viewer, "viewer")
        self._create(operator, "operator")

        vc, vr = self._login(viewer)
        self.assertEqual(vr.status_code, 200)
        vh = {"X-CSRF-Token": vr.get_json()["csrf"]}
        self.assertEqual(vc.get("/api/v1/me").get_json()["user"]["role"], "viewer")
        self.assertEqual(vc.get("/api/v1/lineage").status_code, 200)
        self.assertEqual(vc.get("/api/v1/users").status_code, 403)
        self.assertEqual(vc.post("/api/v1/lineage/0x1/block", headers=vh).status_code, 403)
        self.assertEqual(vc.post("/api/v1/rules", headers=vh, json={}).status_code, 403)
        self.assertEqual(vc.post("/api/v1/incidents", headers=vh,
                                 json={"lineage_id": "0x1"}).status_code, 403)
        self.assertEqual(vc.get("/api/v1/agent/commands").status_code, 401)

        oc, orr = self._login(operator)
        self.assertEqual(orr.status_code, 200)
        oh = {"X-CSRF-Token": orr.get_json()["csrf"]}
        self.assertEqual(oc.get("/api/v1/users").status_code, 403)
        self.assertEqual(oc.post("/api/v1/mode", headers=oh,
                                 json={"mode": "enforce"}).status_code, 403)
        self.assertEqual(oc.post("/api/v1/allowlist", headers=oh,
                                 json={"tier": "hash", "value": "a" * 64}).status_code, 403)
        self.assertEqual(oc.post("/api/v1/cve/update", headers=oh).status_code, 403)
        self.assertEqual(oc.post("/api/v1/lineage/0x000000000000AB12/block",
                                 headers=oh).status_code, 200)
        self.assertEqual(oc.post("/api/v1/incidents", headers=oh,
                                 json={"lineage_id": "0x000000000000AB13"}).status_code, 201)

    def test_password_change_revokes_other_sessions(self):
        ns = str(time.time_ns())[-7:]
        username = f"pwuser_{ns}"
        self._create(username, "operator")
        c1, r1 = self._login(username)
        c2, r2 = self._login(username)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)
        h1 = {"X-CSRF-Token": r1.get_json()["csrf"]}
        self.assertEqual(c2.get("/api/v1/me").status_code, 200)
        new_pw = "new-password-5678"
        r = c1.post("/api/v1/me/password", headers=h1,
                    json={"current_password": USER_PW, "new_password": new_pw})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(c2.get("/api/v1/me").status_code, 401)
        self.assertEqual(c1.get("/api/v1/me").status_code, 200)
        _, old = self._login(username)
        self.assertEqual(old.status_code, 401)
        _, new = self._login(username, new_pw)
        self.assertEqual(new.status_code, 200)
        # wrong current password is rejected
        r = c1.post("/api/v1/me/password", headers=h1,
                    json={"current_password": "wrong-current-pw", "new_password": "x" * 16})
        self.assertEqual(r.status_code, 403)

    def test_totp_login_and_recovery_codes(self):
        ns = str(time.time_ns())[-7:]
        username = f"totp_{ns}"
        self._create(username, "admin")
        c, r = self._login(username)
        self.assertEqual(r.status_code, 200)
        h = {"X-CSRF-Token": r.get_json()["csrf"]}
        setup = c.post("/api/v1/me/totp/setup", headers=h)
        self.assertEqual(setup.status_code, 200)
        secret = setup.get_json()["secret"]
        step = int(time.time() // 30)
        # enabling with the previous window leaves the current window usable
        enable = c.post("/api/v1/me/totp/enable", headers=h,
                        json={"code": sa._totp_code(secret, step - 1)})
        self.assertEqual(enable.status_code, 200, enable.get_data(as_text=True))
        codes = enable.get_json()["recovery_codes"]
        self.assertEqual(len(codes), 10)
        # an authenticated session cannot silently replace/disable enabled 2FA
        re_setup = c.post("/api/v1/me/totp/setup", headers=h)
        self.assertEqual(re_setup.status_code, 400)
        self.assertTrue(sa.get_user(username)["totp_enabled"])
        self.assertEqual(c.post("/api/v1/logout").status_code, 200)

        c2, r = self._login(username)
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertTrue(body.get("totp_required"))
        self.assertFalse(body.get("ok"))
        challenge = body["mfa_token"]
        self.assertEqual(c2.get("/api/v1/me").status_code, 401)
        bad = c2.post("/api/v1/login/totp", json={"mfa_token": challenge, "code": "000000"})
        self.assertEqual(bad.status_code, 401)
        current_step = int(time.time() // 30)
        good = c2.post("/api/v1/login/totp",
                       json={"mfa_token": challenge,
                             "code": sa._totp_code(secret, current_step)})
        self.assertEqual(good.status_code, 200, good.get_data(as_text=True))
        self.assertTrue(good.get_json()["ok"])
        self.assertEqual(c2.get("/api/v1/me").status_code, 200)
        self.assertEqual(c2.post("/api/v1/logout").status_code, 200)

        # recovery code works once, then is consumed
        c3, r = self._login(username)
        challenge = r.get_json()["mfa_token"]
        ok = c3.post("/api/v1/login/totp",
                     json={"mfa_token": challenge, "code": codes[0]})
        self.assertEqual(ok.status_code, 200, ok.get_data(as_text=True))
        self.assertEqual(c3.post("/api/v1/logout").status_code, 200)
        c4, r = self._login(username)
        challenge = r.get_json()["mfa_token"]
        reuse = c4.post("/api/v1/login/totp",
                        json={"mfa_token": challenge, "code": codes[0]})
        self.assertEqual(reuse.status_code, 401)

    def test_admin_user_management_and_last_admin_guard(self):
        ns = str(time.time_ns())[-7:]
        username = f"managed_{ns}"
        self._create(username, "viewer")
        r = self.c.post(f"/api/v1/users/{username}/role", headers=self.h,
                        json={"role": "operator"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["user"]["role"], "operator")
        r = self.c.post(f"/api/v1/users/{username}/disable", headers=self.h)
        self.assertEqual(r.status_code, 200)
        c, login = self._login(username)
        self.assertEqual(login.status_code, 403)
        r = self.c.post(f"/api/v1/users/{username}/enable", headers=self.h)
        self.assertEqual(r.status_code, 200)
        c, login = self._login(username)
        self.assertEqual(login.status_code, 200)
        # admin can revoke the user's sessions
        r = self.c.post(f"/api/v1/users/{username}/sessions/revoke", headers=self.h)
        self.assertEqual(r.status_code, 200)
        self.assertGreaterEqual(r.get_json()["revoked"], 1)
        self.assertEqual(c.get("/api/v1/me").status_code, 401)
        # admin cannot disable/delete self
        self.assertEqual(self.c.post("/api/v1/users/admin/disable", headers=self.h).status_code, 400)
        self.assertEqual(self.c.delete("/api/v1/users/admin", headers=self.h).status_code, 400)
        self.assertEqual(self.c.get("/api/v1/sessions").status_code, 200)
        self.assertEqual(self.c.get("/api/v1/me/sessions").status_code, 200)
        # managed user still exists and can be deleted
        self.assertEqual(self.c.delete(f"/api/v1/users/{username}", headers=self.h).status_code, 200)
        self.created.remove(username)

    def test_last_admin_guard_in_isolated_db(self):
        old_path, old_ready = sa._DB_PATH, sa._DB_READY
        tmp = tempfile.mkdtemp(prefix="sentinel-auth-isolated-")
        sa._DB_PATH = os.path.join(tmp, "sentinel.db")
        sa._DB_READY = False
        try:
            sa.db_init()
            sa.ensure_user("onlyadmin", "admin-password-1234")
            with self.assertRaises(ValueError):
                sa.set_disabled("onlyadmin", True, actor="test")
            with self.assertRaises(ValueError):
                sa.set_role("onlyadmin", "viewer", actor="test")
            with self.assertRaises(ValueError):
                sa.delete_user("onlyadmin", actor="test")
        finally:
            sa._DB_PATH = old_path
            sa._DB_READY = old_ready


if __name__ == "__main__":
    unittest.main(verbosity=2)
