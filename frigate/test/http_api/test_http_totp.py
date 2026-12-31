"""Tests for TOTP 2FA utilities, endpoints, extended session defaults, and migration 042."""

import base64
import os
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from fastapi import Request
from joserfc import jwt
from peewee import SqliteDatabase
from peewee_migrate import Router

from frigate.api import auth as auth_api
from frigate.api.auth import (
    create_encoded_jwt,
    create_totp_challenge_jwt,
    get_current_user,
    hash_password,
)
from frigate.api.fastapi_app import create_fastapi_app
from frigate.app import FrigateApp
from frigate.config import AuthConfig, FrigateConfig
from frigate.config.camera.updater import CameraConfigUpdatePublisher
from frigate.const import JWT_SECRET_ENV_VAR, TOTP_ENCRYPTION_KEY_ENV_VAR
from frigate.models import Event, Recordings, ReviewSegment, User
from frigate.test.http_api.base_http_test import AuthTestClient, BaseTestHttp
from frigate.util.totp import (
    TOTP_ENCRYPTED_PREFIX,
    TOTP_MAX_ATTEMPTS,
    TOTP_PERIOD,
    TotpAttemptTracker,
    build_otpauth_uri,
    consume_recovery_code,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_code,
    generate_totp_secret,
    verify_totp_code,
)

PASSWORD = "correct-horse-battery"


class TestTotpUtilities(unittest.TestCase):
    def test_rfc6238_sha1_test_vector(self):
        # RFC 6238 SHA-1 secret "12345678901234567890" -> 8-digit at t=59 is 94287082
        secret = base64.b32encode(b"12345678901234567890").decode("ascii")
        code = generate_totp_code(secret, timestamp=59)
        self.assertEqual(code, "287082")
        self.assertEqual(verify_totp_code(secret, "287082", timestamp=59), 1)

    def test_verify_window_and_replay_protection(self):
        secret = generate_totp_secret()
        ts = 1_700_000_010.0
        current_step = int(ts // TOTP_PERIOD)
        prev_code = generate_totp_code(secret, timestamp=ts - TOTP_PERIOD)
        cur_code = generate_totp_code(secret, timestamp=ts)
        next_code = generate_totp_code(secret, timestamp=ts + TOTP_PERIOD)
        old_code = generate_totp_code(secret, timestamp=ts - 2 * TOTP_PERIOD)

        self.assertEqual(
            verify_totp_code(secret, prev_code, timestamp=ts), current_step - 1
        )
        self.assertEqual(verify_totp_code(secret, cur_code, timestamp=ts), current_step)
        self.assertEqual(
            verify_totp_code(secret, next_code, timestamp=ts), current_step + 1
        )
        self.assertIsNone(verify_totp_code(secret, old_code, timestamp=ts))

        # Replay of current_step or earlier must be rejected
        self.assertIsNone(
            verify_totp_code(secret, cur_code, last_step=current_step, timestamp=ts)
        )
        self.assertIsNone(
            verify_totp_code(secret, prev_code, last_step=current_step, timestamp=ts)
        )
        # Next step is still accepted
        self.assertEqual(
            verify_totp_code(secret, next_code, last_step=current_step, timestamp=ts),
            current_step + 1,
        )

    def test_build_otpauth_uri_encodes_values(self):
        uri = build_otpauth_uri("user name", "JBSWY3DPEHPK3PXP", issuer="My Frigate")
        self.assertIn("otpauth://totp/My%20Frigate:user%20name?", uri)
        self.assertIn("secret=JBSWY3DPEHPK3PXP", uri)
        self.assertIn("issuer=My%20Frigate", uri)
        self.assertIn("digits=6", uri)
        self.assertIn("period=30", uri)

    def test_encrypt_decrypt_roundtrip_with_env_key(self):
        secret = generate_totp_secret()
        with patch.dict(
            os.environ, {TOTP_ENCRYPTION_KEY_ENV_VAR: "unit-test-totp-key"}
        ):
            encrypted = encrypt_totp_secret(secret)
            self.assertTrue(encrypted.startswith(TOTP_ENCRYPTED_PREFIX))
            self.assertNotIn(secret, encrypted)
            self.assertEqual(decrypt_totp_secret(encrypted), secret)

    def test_decrypt_plaintext_fallback(self):
        secret = generate_totp_secret()
        self.assertEqual(decrypt_totp_secret(secret), secret)

    def test_recovery_codes_single_use(self):
        plaintext, hashed = generate_recovery_codes()
        self.assertEqual(len(plaintext), 8)
        self.assertEqual(len(hashed), 8)

        ok, remaining = consume_recovery_code(plaintext[0], hashed)
        self.assertTrue(ok)
        self.assertEqual(len(remaining), 7)

        # Case/hyphen/space insensitive match works on a different code
        variant = plaintext[1].lower().replace("-", " ")
        ok2, remaining2 = consume_recovery_code(variant, remaining)
        self.assertTrue(ok2)
        self.assertEqual(len(remaining2), 6)

        # Already consumed code fails
        ok3, remaining3 = consume_recovery_code(plaintext[0], remaining2)
        self.assertFalse(ok3)
        self.assertEqual(len(remaining3), 6)

    def test_attempt_tracker_lockout_and_reset(self):
        tracker = TotpAttemptTracker(max_attempts=TOTP_MAX_ATTEMPTS, window_seconds=300)
        now = 1000.0
        for i in range(TOTP_MAX_ATTEMPTS - 1):
            tracker.record_failure("alice", now + i)
            self.assertFalse(tracker.is_locked("alice", now + i))
        tracker.record_failure("alice", now + 10)
        self.assertTrue(tracker.is_locked("alice", now + 11))
        self.assertFalse(tracker.is_locked("bob", now + 11))
        # Expires after window
        self.assertFalse(tracker.is_locked("alice", now + 311))
        # Reset clears immediately
        tracker.reset("alice")
        self.assertFalse(tracker.is_locked("alice", now + 11))


class TestSessionDefaultsAndMigration(unittest.TestCase):
    def test_extended_session_defaults(self):
        cfg = AuthConfig()
        self.assertEqual(cfg.session_length, 2592000)
        self.assertEqual(cfg.refresh_time, 1296000)

    def test_short_session_clamps_default_refresh_time(self):
        cfg = AuthConfig(session_length=3600)
        self.assertEqual(cfg.session_length, 3600)
        self.assertEqual(cfg.refresh_time, 1800)

        # Explicit refresh_time is preserved
        explicit = AuthConfig(session_length=3600, refresh_time=600)
        self.assertEqual(explicit.refresh_time, 600)

    def test_migration_042_apply_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test.db")
            db = SqliteDatabase(db_path)
            router = Router(db)
            router.run()

            cols = {row[1] for row in db.execute_sql('PRAGMA table_info("user")')}
            self.assertTrue(
                {
                    "totp_enabled",
                    "totp_secret",
                    "totp_recovery_codes",
                    "totp_last_step",
                }.issubset(cols)
            )

            tables = {
                row[0]
                for row in db.execute_sql(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            self.assertIn("revokedtoken", tables)

            indexes = {
                row[0]
                for row in db.execute_sql(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                )
            }
            self.assertIn("timeline_camera_timestamp", indexes)
            self.assertIn("event_recognized_license_plate", indexes)
            self.assertIn("previews_camera_start_time_end_time", indexes)
            self.assertIn("userreviewstatus_review_segment", indexes)

            router.rollback()
            indexes_after_045_rb = {
                row[0]
                for row in db.execute_sql(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                )
            }
            self.assertNotIn(
                "previews_camera_start_time_end_time", indexes_after_045_rb
            )
            self.assertNotIn("userreviewstatus_review_segment", indexes_after_045_rb)
            self.assertIn("timeline_camera_timestamp", indexes_after_045_rb)

            router.rollback()
            indexes_after_044_rb = {
                row[0]
                for row in db.execute_sql(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                )
            }
            self.assertNotIn("timeline_camera_timestamp", indexes_after_044_rb)
            self.assertNotIn("event_recognized_license_plate", indexes_after_044_rb)
            tables_after_044_rb = {
                row[0]
                for row in db.execute_sql(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            self.assertIn("revokedtoken", tables_after_044_rb)

            router.rollback()
            tables_after_043_rb = {
                row[0]
                for row in db.execute_sql(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            self.assertNotIn("revokedtoken", tables_after_043_rb)

            router.rollback()
            cols_after_rollback = {
                row[1] for row in db.execute_sql('PRAGMA table_info("user")')
            }
            self.assertFalse(
                {
                    "totp_enabled",
                    "totp_secret",
                    "totp_recovery_codes",
                    "totp_last_step",
                }
                & cols_after_rollback
            )

            router.run()
            cols_after_remigrate = {
                row[1] for row in db.execute_sql('PRAGMA table_info("user")')
            }
            self.assertTrue(
                {
                    "totp_enabled",
                    "totp_secret",
                    "totp_recovery_codes",
                    "totp_last_step",
                }.issubset(cols_after_remigrate)
            )
            db.close()


@patch.dict(
    os.environ,
    {
        JWT_SECRET_ENV_VAR: "test-secret",
        TOTP_ENCRYPTION_KEY_ENV_VAR: "test-totp-key",
    },
)
class TestHttpTotpAndSession(BaseTestHttp):
    def setUp(self):
        super().setUp(models=[Event, Recordings, ReviewSegment, User])
        self.minimal_config = {
            "mqtt": {"host": "mqtt"},
            "auth": {"enabled": True, "hash_iterations": 10},
            "networking": {"listen": {"external": 8971}},
            "cameras": {
                "front_door": {
                    "ffmpeg": {
                        "inputs": [
                            {"path": "rtsp://10.0.0.1:554/video", "roles": ["detect"]}
                        ]
                    },
                    "detect": {"height": 1080, "width": 1920, "fps": 5},
                }
            },
        }
        User.delete().execute()
        self._insert_user("admin", "admin")
        self._insert_user("bob", "viewer")
        auth_api.totp_attempts.reset("admin")
        auth_api.totp_attempts.reset("bob")

        self.app = self._create_app()

        async def mock_get_current_user(request: Request):
            return {
                "username": request.headers.get("remote-user"),
                "role": request.headers.get("remote-role"),
            }

        self.app.dependency_overrides[get_current_user] = mock_get_current_user

    def tearDown(self):
        self.app.dependency_overrides.clear()
        auth_api.totp_attempts.reset("admin")
        auth_api.totp_attempts.reset("bob")
        super().tearDown()

    def _insert_user(self, username: str, role: str):
        User.insert(
            {
                User.username: username,
                User.role: role,
                User.password_hash: hash_password(PASSWORD, iterations=10),
                User.notification_tokens: [],
            }
        ).execute()

    def _create_app(self):
        mock_publisher = Mock(spec=CameraConfigUpdatePublisher)
        mock_publisher.publisher = MagicMock()
        return create_fastapi_app(
            FrigateConfig(**self.minimal_config),
            self.db,
            None,
            None,
            None,
            None,
            None,
            None,
            mock_publisher,
            None,
            enforce_default_admin=False,
        )

    def _headers(self, username: str, role: str) -> dict[str, str]:
        return {"remote-user": username, "remote-role": role}

    def _enroll_user(self, client: AuthTestClient, username: str, role: str):
        setup_resp = client.post(
            f"/users/{username}/totp/setup",
            json={"password": PASSWORD},
            headers=self._headers(username, role),
        )
        self.assertEqual(setup_resp.status_code, 200)
        secret = setup_resp.json()["secret"]
        self.assertIn("otpauth://totp/", setup_resp.json()["otpauth_uri"])

        # Secret stored encrypted in DB
        db_user = User.get_by_id(username)
        self.assertFalse(db_user.totp_enabled)
        self.assertTrue(db_user.totp_secret.startswith(TOTP_ENCRYPTED_PREFIX))
        self.assertNotIn(secret, db_user.totp_secret)

        code = generate_totp_code(secret)
        enable_resp = client.post(
            f"/users/{username}/totp/enable",
            json={"code": code},
            headers=self._headers(username, role),
        )
        self.assertEqual(enable_resp.status_code, 200)
        recovery_codes = enable_resp.json()["recovery_codes"]
        self.assertEqual(len(recovery_codes), 8)
        return secret, recovery_codes

    def test_cookie_max_age_expires_and_sliding_refresh(self):
        with AuthTestClient(self.app) as client:
            login_resp = client.post(
                "/login", json={"user": "bob", "password": PASSWORD}
            )
            self.assertEqual(login_resp.status_code, 200)
            cookie_header = login_resp.headers["set-cookie"]
            self.assertIn("Max-Age=2592000", cookie_header)
            self.assertIn("expires=", cookie_header.lower())

            # Token with >15 days left does NOT refresh
            client.cookies.clear()
            fresh_token = create_encoded_jwt(
                "bob", "viewer", int(time.time()) + 20 * 86400, self.app.jwt_token
            )
            client.cookies.set("frigate_token", fresh_token)
            auth_resp = client.get("/auth", headers={"x-server-port": "8971"})
            self.assertEqual(auth_resp.status_code, 202)
            self.assertNotIn("set-cookie", auth_resp.headers)

            # Token with <15 days left DOES refresh
            client.cookies.clear()
            expiring_token = create_encoded_jwt(
                "bob", "viewer", int(time.time()) + 10 * 86400, self.app.jwt_token
            )
            client.cookies.set("frigate_token", expiring_token)
            auth_resp2 = client.get("/auth", headers={"x-server-port": "8971"})
            self.assertEqual(auth_resp2.status_code, 202)
            self.assertIn("set-cookie", auth_resp2.headers)
            self.assertIn("Max-Age=2592000", auth_resp2.headers["set-cookie"])

    def test_full_totp_lifecycle_and_security_properties(self):
        with AuthTestClient(self.app) as client:
            # Initially disabled
            status_resp = client.get(
                "/users/bob/totp", headers=self._headers("bob", "viewer")
            )
            self.assertEqual(status_resp.status_code, 200)
            self.assertEqual(
                status_resp.json(),
                {"enabled": False, "recovery_codes_remaining": 0},
            )

            # Enroll bob
            secret, recovery_codes = self._enroll_user(client, "bob", "viewer")

            # Profile and /users reflect totp_enabled=True
            profile_resp = client.get(
                "/profile", headers=self._headers("bob", "viewer")
            )
            self.assertTrue(profile_resp.json()["totp_enabled"])

            users_resp = client.get("/users", headers=self._headers("admin", "admin"))
            by_name = {u["username"]: u for u in users_resp.json()}
            self.assertTrue(by_name["bob"]["totp_enabled"])
            self.assertFalse(by_name["admin"]["totp_enabled"])

            # Wrong password must NOT reveal totp_required
            bad_pw = client.post("/login", json={"user": "bob", "password": "wrong"})
            self.assertEqual(bad_pw.status_code, 401)
            self.assertNotIn("totp_required", bad_pw.json())

            # Step 1 login returns challenge without cookie
            step1 = client.post("/login", json={"user": "bob", "password": PASSWORD})
            self.assertEqual(step1.status_code, 401)
            self.assertTrue(step1.json()["totp_required"])
            challenge = step1.json()["totp_challenge"]
            self.assertNotIn("set-cookie", step1.headers)

            # Challenge JWT must NEVER pass /auth as Bearer or cookie
            client.cookies.clear()
            bearer_resp = client.get(
                "/auth",
                headers={
                    "x-server-port": "8971",
                    "authorization": f"Bearer {challenge}",
                },
            )
            self.assertEqual(bearer_resp.status_code, 401)
            client.cookies.set("frigate_token", challenge)
            cookie_resp = client.get("/auth", headers={"x-server-port": "8971"})
            self.assertEqual(cookie_resp.status_code, 401)
            client.cookies.clear()

            # Replay of the enrollment TOTP code must fail
            enrolled_step = User.get_by_id("bob").totp_last_step
            same_code = generate_totp_code(secret, timestamp=enrolled_step * 30)
            replay_resp = client.post(
                "/login",
                json={"totp_challenge": challenge, "totp_code": same_code},
            )
            self.assertEqual(replay_resp.status_code, 401)
            self.assertTrue(replay_resp.json()["totp_required"])

            # Reset last_step to simulate next 30s window and test step 2 login
            User.update(totp_last_step=None).where(User.username == "bob").execute()
            step2 = client.post(
                "/login",
                json={
                    "totp_challenge": challenge,
                    "totp_code": generate_totp_code(secret),
                },
            )
            self.assertEqual(step2.status_code, 200)
            self.assertIn("frigate_token=", step2.headers["set-cookie"])

            # Single-step login with recovery code succeeds and consumes it
            single = client.post(
                "/login",
                json={
                    "user": "bob",
                    "password": PASSWORD,
                    "totp_code": recovery_codes[0],
                },
            )
            self.assertEqual(single.status_code, 200)
            status_after = client.get(
                "/users/bob/totp", headers=self._headers("bob", "viewer")
            )
            self.assertEqual(status_after.json()["recovery_codes_remaining"], 7)

            # Reusing consumed recovery code fails
            reused = client.post(
                "/login",
                json={
                    "user": "bob",
                    "password": PASSWORD,
                    "totp_code": recovery_codes[0],
                },
            )
            self.assertEqual(reused.status_code, 401)

            # Regenerate recovery codes (advance past last_step)
            User.update(totp_last_step=None).where(User.username == "bob").execute()
            regen = client.post(
                "/users/bob/totp/recovery-codes",
                json={"password": PASSWORD, "code": generate_totp_code(secret)},
                headers=self._headers("bob", "viewer"),
            )
            self.assertEqual(regen.status_code, 200)
            new_codes = regen.json()["recovery_codes"]
            self.assertEqual(len(new_codes), 8)
            self.assertNotEqual(new_codes[0], recovery_codes[1])

            # Self-disable requires password and valid code
            bad_disable = client.post(
                "/users/bob/totp/disable",
                json={"password": PASSWORD, "code": "000000"},
                headers=self._headers("bob", "viewer"),
            )
            self.assertEqual(bad_disable.status_code, 401)
            ok_disable = client.post(
                "/users/bob/totp/disable",
                json={"password": PASSWORD, "code": new_codes[0]},
                headers=self._headers("bob", "viewer"),
            )
            self.assertEqual(ok_disable.status_code, 200)
            self.assertFalse(User.get_by_id("bob").totp_enabled)

    def test_totp_lockout_and_challenge_expiry(self):
        with AuthTestClient(self.app) as client:
            self._enroll_user(client, "bob", "viewer")
            expired_challenge = jwt.encode(
                {"alg": "HS256"},
                {
                    "sub": "bob",
                    "purpose": "totp_challenge",
                    "exp": int(time.time()) - 10,
                    "iat": int(time.time()) - 310,
                },
                self.app.jwt_token,
            )
            expired_resp = client.post(
                "/login",
                json={"totp_challenge": expired_challenge, "totp_code": "123456"},
            )
            self.assertEqual(expired_resp.status_code, 401)
            self.assertNotIn("totp_required", expired_resp.json())

            challenge = create_totp_challenge_jwt("bob", self.app.jwt_token)
            for _ in range(TOTP_MAX_ATTEMPTS):
                r = client.post(
                    "/login",
                    json={"totp_challenge": challenge, "totp_code": "000000"},
                )
                self.assertEqual(r.status_code, 401)

            locked = client.post(
                "/login",
                json={"totp_challenge": challenge, "totp_code": "000000"},
            )
            self.assertEqual(locked.status_code, 429)

    def test_totp_access_control_and_admin_reset(self):
        with AuthTestClient(self.app) as client:
            self._enroll_user(client, "admin", "admin")

            # Non-admin cannot access/setup/disable/regenerate another user's 2FA
            self.assertEqual(
                client.get(
                    "/users/admin/totp", headers=self._headers("bob", "viewer")
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/users/admin/totp/setup",
                    json={"password": PASSWORD},
                    headers=self._headers("bob", "viewer"),
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/users/admin/totp/disable",
                    json={},
                    headers=self._headers("bob", "viewer"),
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/users/admin/totp/recovery-codes",
                    json={"password": PASSWORD, "code": "123456"},
                    headers=self._headers("bob", "viewer"),
                ).status_code,
                403,
            )

            # Admin cannot set up 2FA on bob's behalf, but CAN reset bob's 2FA
            self._enroll_user(client, "bob", "viewer")
            self.assertEqual(
                client.post(
                    "/users/bob/totp/setup",
                    json={"password": PASSWORD},
                    headers=self._headers("admin", "admin"),
                ).status_code,
                403,
            )
            reset_resp = client.post(
                "/users/bob/totp/disable",
                json={},
                headers=self._headers("admin", "admin"),
            )
            self.assertEqual(reset_resp.status_code, 200)
            self.assertFalse(User.get_by_id("bob").totp_enabled)

    def test_reset_admin_password_clears_admin_totp(self):
        with AuthTestClient(self.app) as client:
            self._enroll_user(client, "admin", "admin")
            self.assertTrue(User.get_by_id("admin").totp_enabled)

        config = FrigateConfig(
            **{
                **self.minimal_config,
                "auth": {"enabled": True, "reset_admin_password": True},
            }
        )
        FrigateApp.init_auth(SimpleNamespace(config=config))

        admin = User.get_by_id("admin")
        self.assertFalse(admin.totp_enabled)
        self.assertIsNone(admin.totp_secret)
        self.assertIsNone(admin.totp_recovery_codes)
        self.assertIsNone(admin.totp_last_step)
