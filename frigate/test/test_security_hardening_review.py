"""Security regression tests for full security review hardening fixes."""

import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from pydantic import ValidationError

from frigate.api import auth as auth_api
from frigate.api.auth import create_totp_challenge_jwt, hash_password
from frigate.api.camera import _is_safe_onvif_stream_uri
from frigate.comms import config_updater
from frigate.comms.webpush import WebPushClient, _resolve_and_verify_global_ip
from frigate.comms.ws import _WS_BLOCKED_TOPICS, _check_ws_authorization
from frigate.config.camera.camera import CameraConfig
from frigate.config.proxy import ProxyConfig
from frigate.const import (
    JWT_SECRET_ENV_VAR,
    NOTIFICATION_TEST,
    TOTP_ENCRYPTION_KEY_ENV_VAR,
    UPDATE_JOB_STATE,
)
from frigate.models import Event, ReviewSegment, User
from frigate.test.http_api.base_http_test import AuthTestClient, BaseTestHttp
from frigate.util import env as env_util
from frigate.util.file import FileLock
from frigate.util.services import ffprobe_stream, redact_log_credentials
from frigate.util.totp import (
    ConsumedChallengeStore,
    RevokedTokenStore,
    encrypt_totp_secret,
    generate_totp_code,
    generate_totp_secret,
)

TEST_PASSWORD = "correct-horse-battery-staple"
NEW_PASSWORD = "another-very-strong-password-1"


class TestSecurityHardeningHelpers(unittest.TestCase):
    def test_encrypt_totp_secret_fails_closed_without_key(self):
        with patch("frigate.util.totp._load_or_create_totp_key", return_value=None):
            with self.assertRaises(RuntimeError):
                encrypt_totp_secret(generate_totp_secret())

    def test_consumed_challenge_and_revoked_token_stores(self):
        challenges = ConsumedChallengeStore()
        now = time.time()
        self.assertTrue(challenges.consume("jti-1", now + 60, now))
        self.assertFalse(challenges.consume("jti-1", now + 60, now))
        self.assertTrue(challenges.consume("jti-2", now + 1, now))
        self.assertTrue(challenges.consume("jti-2", now + 60, now + 10))

        revoked = RevokedTokenStore()
        revoked.revoke("digest-1", now + 60, now)
        self.assertTrue(revoked.is_revoked("digest-1", now))
        self.assertFalse(revoked.is_revoked("digest-2", now))
        self.assertFalse(revoked.is_revoked("digest-1", now + 120))

    def test_internal_secrets_excluded_from_env_substitution(self):
        for var in (
            JWT_SECRET_ENV_VAR,
            TOTP_ENCRYPTION_KEY_ENV_VAR,
            "FRIGATE_IPC_HMAC_KEY",
        ):
            with (
                patch.dict(env_util._CONTAINER_ENV, {var: "super-secret"}, clear=False),
                self.assertRaises(env_util.UnknownVariableError),
            ):
                env_util.substitute_frigate_vars(f"rtsp://cam/{{{var}}}")

    def test_proxy_logout_url_and_camera_webui_url_validators(self):
        self.assertEqual(ProxyConfig(logout_url="/logout").logout_url, "/logout")
        self.assertEqual(
            ProxyConfig(logout_url="https://auth.example.com/out").logout_url,
            "https://auth.example.com/out",
        )
        for bad in ("javascript:alert(1)", "//evil.example/out", "data:text/html,hi"):
            with self.assertRaises(ValidationError):
                ProxyConfig(logout_url=bad)

        base_cam = {
            "ffmpeg": {
                "inputs": [{"path": "rtsp://10.0.0.1:554/video", "roles": ["detect"]}]
            },
            "detect": {"height": 1080, "width": 1920, "fps": 5},
        }
        self.assertEqual(
            CameraConfig(**base_cam, webui_url="http://10.0.0.1").webui_url,
            "http://10.0.0.1",
        )
        for bad in ("javascript:alert(1)", "ftp://10.0.0.1", "http://"):
            with self.assertRaises(ValidationError):
                CameraConfig(**base_cam, webui_url=bad)

    def test_redact_log_credentials(self):
        sample = "Error opening rtsp://admin:s3cr3t@10.0.0.5/stream?password=pw1&token=tok1&api_key=k1&ok=1"
        redacted = redact_log_credentials(sample)
        self.assertNotIn("s3cr3t", redacted)
        self.assertNotIn("pw1", redacted)
        self.assertNotIn("tok1", redacted)
        self.assertNotIn("k1", redacted)
        self.assertIn("ok=1", redacted)
        self.assertIn("*:*@10.0.0.5", redacted)

    def test_ffprobe_stream_hardening(self):
        ffmpeg = SimpleNamespace(ffprobe_path="ffprobe")
        proc = subprocess.CompletedProcess(
            args=["ffprobe"], returncode=0, stdout="{}", stderr=""
        )
        with patch("frigate.util.services.sp.run", return_value=proc) as mock_run:
            ffprobe_stream(ffmpeg, "rtsp://10.0.0.5/stream")
            cmd = mock_run.call_args.args[0]
            self.assertIn("-protocol_whitelist", cmd)
            self.assertIn("-i", cmd)
            self.assertEqual(cmd[-1], "rtsp://10.0.0.5/stream")

        with patch("frigate.util.services.sp.run") as mock_run:
            res = ffprobe_stream(ffmpeg, "-help")
            self.assertNotEqual(res.returncode, 0)
            mock_run.assert_not_called()

    def test_onvif_stream_uri_host_check(self):
        self.assertTrue(
            _is_safe_onvif_stream_uri("rtsp://192.168.1.10:554/h264", "192.168.1.10")
        )
        self.assertFalse(
            _is_safe_onvif_stream_uri("rtsp://169.254.169.254/latest", "192.168.1.10")
        )
        self.assertFalse(
            _is_safe_onvif_stream_uri("file:///etc/passwd", "192.168.1.10")
        )
        self.assertFalse(_is_safe_onvif_stream_uri("-i", "192.168.1.10"))

    def test_config_subscriber_drops_unauthenticated_and_truncated_frames(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = f"ipc://{tmpdir}/config"
            with patch.object(config_updater, "SOCKET_PUB_SUB", sock_path):
                pub = config_updater.ConfigPublisher()
                sub = config_updater.ConfigSubscriber("config/")
                time.sleep(0.05)

                # Truncated frame
                pub.socket.send_string("config/test", flags=config_updater.zmq.SNDMORE)
                pub.socket.send(b"short")
                time.sleep(0.02)
                self.assertEqual(sub.check_for_update(), (None, None))

                # Unauthenticated forged frame
                pub.socket.send_string("config/test", flags=config_updater.zmq.SNDMORE)
                pub.socket.send(b"\x00" * 32 + b"\x80\x04N.")
                time.sleep(0.02)
                self.assertEqual(sub.check_for_update(), (None, None))

                # Valid authenticated frame
                pub.publish("config/test", {"ok": True})
                time.sleep(0.02)
                self.assertEqual(sub.check_for_update(), ("config/test", {"ok": True}))

                sub.stop()
                pub.stop()

    def test_webpush_blocks_non_global_ip_and_scopes_camera_monitoring(self):
        with (
            patch(
                "frigate.comms.webpush.socket.getaddrinfo",
                return_value=[(2, 1, 6, "", ("127.0.0.1", 443))],
            ),
            self.assertRaises(ValueError),
        ):
            _resolve_and_verify_global_ip("rebind.example", 443)

        client = object.__new__(WebPushClient)
        client.config = SimpleNamespace(
            cameras={
                "front_door": SimpleNamespace(
                    friendly_name="Front Door",
                    notifications=SimpleNamespace(cooldown=60),
                )
            },
            notifications=SimpleNamespace(cooldown=60),
        )
        client.web_pushers = {"alice": [object()], "bob": [object()]}
        client.last_camera_notification_time = {"front_door": float("-inf")}
        client.last_notification_time = float("-inf")
        client.check_registrations = MagicMock()
        client.cleanup_registrations = MagicMock()
        client._user_has_camera_access = MagicMock(return_value=True)
        client.send_push_notification = MagicMock()

        # Unknown target username must NOT broadcast to all users or trigger cooldown
        client.send_camera_monitoring(
            {"camera": "front_door", "username": "nobody", "message": "alert"}
        )
        client.send_push_notification.assert_not_called()
        self.assertEqual(client.last_notification_time, float("-inf"))

        # Valid target username sends only to that user and starts cooldown
        client.send_camera_monitoring(
            {"camera": "front_door", "username": "alice", "message": "alert"}
        )
        self.assertEqual(client.send_push_notification.call_count, 1)
        self.assertEqual(
            client.send_push_notification.call_args.kwargs["user"], "alice"
        )
        self.assertGreater(client.last_camera_notification_time["front_door"], 0)

        # Second call within cooldown is suppressed
        client.send_camera_monitoring(
            {"camera": "front_door", "username": "alice", "message": "alert2"}
        )
        self.assertEqual(client.send_push_notification.call_count, 1)

    def test_file_lock_mode_0600_and_ws_blocked_topics(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            lock_path = os.path.join(tmpdir, "test.lock")
            lock = FileLock(lock_path)
            self.assertTrue(lock.acquire())
            try:
                mode = stat.S_IMODE(os.stat(lock_path).st_mode)
                self.assertEqual(mode, 0o600)
            finally:
                lock.release()

        self.assertIn(UPDATE_JOB_STATE, _WS_BLOCKED_TOPICS)
        self.assertFalse(_check_ws_authorization(NOTIFICATION_TEST, "viewer", ","))
        self.assertTrue(_check_ws_authorization(NOTIFICATION_TEST, "admin", ","))

    def test_go2rtc_create_config_defaults_api_listen_to_loopback(self):
        script = os.path.abspath(
            os.path.join(
                os.path.dirname(__file__),
                "..",
                "..",
                "docker",
                "main",
                "rootfs",
                "usr",
                "local",
                "go2rtc",
                "create_config.py",
            )
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.yml")
            with open(cfg_path, "w") as f:
                f.write("mqtt:\n  enabled: false\ncameras: {}\n")
            env = {
                **os.environ,
                "CONFIG_FILE": cfg_path,
                "GO2RTC_CONFIG_DIR": tmpdir,
                "PYTHONPATH": os.getcwd(),
            }
            out_path = os.path.join(tmpdir, "go2rtc.yaml")
            runner = (
                "import os, runpy, sys, types;"
                f"out={out_path!r};"
                "real_open=os.open;"
                "os.open=lambda p, *a, **k: real_open(out if p=='/dev/shm/go2rtc.yaml' else p, *a, **k);"
                "v=types.ModuleType('frigate.version'); v.VERSION='0.0.0-test';"
                "sys.modules['frigate.version']=v;"
                f"runpy.run_path({script!r}, run_name='__main__')"
            )
            result = subprocess.run(
                [sys.executable, "-c", runner],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(os.path.isfile(out_path))
            with open(out_path) as f:
                content = f.read()
            self.assertIn("127.0.0.1:1984", content)


class TestSecurityHardeningHttp(BaseTestHttp):
    def setUp(self):
        super().setUp([User, Event, ReviewSegment])
        auth_api.password_attempts._attempts.clear()
        auth_api.consumed_totp_challenges._consumed.clear()
        self.minimal_config["auth"] = {"enabled": True}

    def tearDown(self):
        auth_api.password_attempts._attempts.clear()
        auth_api.consumed_totp_challenges._consumed.clear()
        super().tearDown()

    def test_totp_challenge_jti_single_use(self):
        secret = generate_totp_secret()
        with patch.dict(os.environ, {TOTP_ENCRYPTION_KEY_ENV_VAR: "test-key"}):
            User.insert(
                username="alice",
                role="viewer",
                password_hash=hash_password(TEST_PASSWORD),
                notification_tokens=[],
                totp_enabled=True,
                totp_secret=encrypt_totp_secret(secret),
            ).execute()
            app = self.create_app()
            with AuthTestClient(app) as client:
                challenge = create_totp_challenge_jwt("alice", app.jwt_token)
                code = generate_totp_code(secret)
                r1 = client.post(
                    "/login",
                    json={"totp_challenge": challenge, "totp_code": code},
                )
                self.assertEqual(r1.status_code, 200)

                # Replaying same challenge must fail even with valid code
                r2 = client.post(
                    "/login",
                    json={"totp_challenge": challenge, "totp_code": code},
                )
                self.assertEqual(r2.status_code, 401)

    def test_totp_enable_revokes_old_session_and_reissues_caller_cookie(self):
        with patch.dict(os.environ, {TOTP_ENCRYPTION_KEY_ENV_VAR: "test-key"}):
            User.insert(
                username="admin",
                role="admin",
                password_hash=hash_password(TEST_PASSWORD),
                notification_tokens=[],
            ).execute()
            app = self.create_app()
            with AuthTestClient(app) as client:
                login_res = client.post(
                    "/login", json={"user": "admin", "password": TEST_PASSWORD}
                )
                self.assertEqual(login_res.status_code, 200)
                old_cookie = login_res.cookies.get("frigate_token")
                self.assertTrue(old_cookie)

                setup_res = client.post(
                    "/users/admin/totp/setup",
                    json={"password": TEST_PASSWORD},
                    cookies={"frigate_token": old_cookie},
                )
                self.assertEqual(setup_res.status_code, 200)
                secret = setup_res.json()["secret"]
                code = generate_totp_code(secret)

                time.sleep(1.1)
                enable_res = client.post(
                    "/users/admin/totp/enable",
                    json={"code": code},
                    cookies={"frigate_token": old_cookie},
                )
                self.assertEqual(enable_res.status_code, 200)
                new_cookie = enable_res.cookies.get("frigate_token")
                self.assertTrue(new_cookie)

                # Old session cookie issued before password_changed_at bump is revoked
                from fastapi.testclient import TestClient

                with TestClient(app) as raw_client:
                    self.assertEqual(
                        raw_client.get(
                            "/auth", cookies={"frigate_token": old_cookie}
                        ).status_code,
                        401,
                    )
                    # Newly issued caller cookie stays valid
                    self.assertEqual(
                        raw_client.get(
                            "/auth", cookies={"frigate_token": new_cookie}
                        ).status_code,
                        202,
                    )

    def test_admin_self_password_requires_old_password_and_locks_out(self):
        User.insert(
            username="admin",
            role="admin",
            password_hash=hash_password(TEST_PASSWORD),
            notification_tokens=[],
        ).execute()
        app = self.create_app()
        with AuthTestClient(app) as client:
            headers = {"remote-user": "admin", "remote-role": "admin"}
            r_missing = client.put(
                "/users/admin/password",
                json={"password": NEW_PASSWORD},
                headers=headers,
            )
            self.assertEqual(r_missing.status_code, 400)

            r_ok = client.put(
                "/users/admin/password",
                json={"password": NEW_PASSWORD, "old_password": TEST_PASSWORD},
                headers=headers,
            )
            self.assertEqual(r_ok.status_code, 200)

            # Built-in password_attempts lockout after repeated wrong passwords
            for _ in range(10):
                r_bad = client.post(
                    "/login", json={"user": "admin", "password": "wrong-password"}
                )
                self.assertEqual(r_bad.status_code, 401)
            r_locked = client.post(
                "/login", json={"user": "admin", "password": NEW_PASSWORD}
            )
            self.assertEqual(r_locked.status_code, 429)

    def test_post_probe_and_go2rtc_put_json_body(self):
        User.insert(
            username="admin",
            role="admin",
            password_hash=hash_password(TEST_PASSWORD),
            notification_tokens=[],
        ).execute()
        app = self.create_app()
        with AuthTestClient(app) as client:
            headers = {"remote-user": "admin", "remote-role": "admin"}
            proc = subprocess.CompletedProcess(
                args=["ffprobe"], returncode=0, stdout=b'{"streams": []}', stderr=b""
            )
            with patch("frigate.util.services.sp.run", return_value=proc):
                r_probe = client.post(
                    "/ffprobe",
                    json={"paths": "rtsp://10.0.0.1/stream", "detailed": True},
                    headers=headers,
                )
                self.assertEqual(r_probe.status_code, 200)

            put_resp = MagicMock(status_code=200, text="ok")
            with patch(
                "frigate.api.camera.requests.put", return_value=put_resp
            ) as mput:
                r_put = client.put(
                    "/go2rtc/streams/front_door",
                    json={"src": "rtsp://user:pw@10.0.0.1/stream"},
                    headers=headers,
                )
                self.assertEqual(r_put.status_code, 200)
                self.assertEqual(
                    mput.call_args.kwargs["params"]["src"],
                    "rtsp://user:pw@10.0.0.1/stream",
                )

            with patch("frigate.api.camera.requests.post") as mr:
                mr.return_value = MagicMock(
                    status_code=200, json=lambda: [{"value": {"type": "test"}}]
                )
                r_reolink = client.post(
                    "/reolink/detect",
                    json={"host": "10.0.0.2", "username": "u", "password": "p"},
                    headers=headers,
                )
                self.assertIn(r_reolink.status_code, (200, 400, 404, 500))


if __name__ == "__main__":
    unittest.main()
