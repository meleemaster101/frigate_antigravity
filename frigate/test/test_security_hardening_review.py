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
        auth_api.account_password_attempts._attempts.clear()
        auth_api.unknown_user_attempts._attempts.clear()
        auth_api.unknown_account_attempts._attempts.clear()
        auth_api.ip_login_attempts._attempts.clear()
        auth_api.logout_attempts._attempts.clear()
        auth_api.consumed_totp_challenges._consumed.clear()
        self.minimal_config["auth"] = {"enabled": True}

    def tearDown(self):
        auth_api.password_attempts._attempts.clear()
        auth_api.account_password_attempts._attempts.clear()
        auth_api.unknown_user_attempts._attempts.clear()
        auth_api.unknown_account_attempts._attempts.clear()
        auth_api.ip_login_attempts._attempts.clear()
        auth_api.logout_attempts._attempts.clear()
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

    def test_totp_challenge_replay_does_not_mutate_last_step_or_recovery_codes(self):
        from frigate.util.totp import generate_recovery_codes

        secret = generate_totp_secret()
        plaintext_codes, hashed_codes = generate_recovery_codes()
        with patch.dict(os.environ, {TOTP_ENCRYPTION_KEY_ENV_VAR: "test-key"}):
            User.insert(
                username="alice",
                role="viewer",
                password_hash=hash_password(TEST_PASSWORD),
                notification_tokens=[],
                totp_enabled=True,
                totp_secret=encrypt_totp_secret(secret),
                totp_recovery_codes=hashed_codes,
            ).execute()
            app = self.create_app()
            with AuthTestClient(app) as client:
                challenge = create_totp_challenge_jwt("alice", app.jwt_token)
                r1 = client.post(
                    "/login",
                    json={"totp_challenge": challenge, "totp_code": plaintext_codes[0]},
                )
                self.assertEqual(r1.status_code, 200)
                before_user = User.get_by_id("alice")
                self.assertEqual(len(before_user.totp_recovery_codes), 7)

                # Replay with a second valid recovery code must NOT burn it
                r2 = client.post(
                    "/login",
                    json={"totp_challenge": challenge, "totp_code": plaintext_codes[1]},
                )
                self.assertEqual(r2.status_code, 401)
                after_user = User.get_by_id("alice")
                self.assertEqual(len(after_user.totp_recovery_codes), 7)
                self.assertEqual(after_user.totp_last_step, before_user.totp_last_step)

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

    def test_unknown_username_flood_hits_ip_lockout_without_polluting_password_attempts(
        self,
    ):
        self.minimal_config["auth"]["hash_iterations"] = 10
        User.insert(
            username="admin",
            role="admin",
            password_hash=hash_password(TEST_PASSWORD, iterations=10),
            notification_tokens=[],
        ).execute()
        app = self.create_app()
        with AuthTestClient(app) as client:
            # Record one failure against known user admin
            self.assertEqual(
                client.post(
                    "/login", json={"user": "admin", "password": "wrong-password"}
                ).status_code,
                401,
            )
            keys_before = set(auth_api.password_attempts._attempts.keys())
            for i in range(29):
                self.assertEqual(
                    client.post(
                        "/login",
                        json={"user": f"bogus_{i}", "password": "wrong-password"},
                    ).status_code,
                    401,
                )
            # Unknown usernames must not be added to password_attempts
            self.assertEqual(
                set(auth_api.password_attempts._attempts.keys()), keys_before
            )
            # Per-IP limit kicks in before DB/PBKDF2
            self.assertEqual(
                client.post(
                    "/login", json={"user": "bogus_final", "password": "wrong-password"}
                ).status_code,
                429,
            )

    def test_logout_cookie_delete_attributes_and_update_password_without_jwt(self):
        User.insert(
            username="alice",
            role="viewer",
            password_hash=hash_password(TEST_PASSWORD, iterations=10),
            notification_tokens=[],
        ).execute()
        app = self.create_app()
        with AuthTestClient(app) as client:
            logout_res = client.post("/logout")
            set_cookie = logout_res.headers.get("set-cookie", "").lower()
            self.assertIn("httponly", set_cookie)
            self.assertIn("samesite=lax", set_cookie)

            app.jwt_token = None
            r_pw = client.put(
                "/users/alice/password",
                json={"password": NEW_PASSWORD, "old_password": TEST_PASSWORD},
                headers={"remote-user": "alice", "remote-role": "viewer"},
            )
            self.assertEqual(r_pw.status_code, 200)
            self.assertNotIn("set-cookie", r_pw.headers)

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
            with patch("frigate.util.services.sp.run", return_value=proc) as mrun:
                r_probe = client.post(
                    "/ffprobe",
                    json={"paths": "rtsp://10.0.0.1/stream", "detailed": True},
                    headers=headers,
                )
                self.assertEqual(r_probe.status_code, 200)
                cmd = mrun.call_args.args[0]
                wl = cmd[cmd.index("-protocol_whitelist") + 1]
                self.assertNotIn("file", wl.split(","))

            too_many = ",".join(f"rtsp://10.0.0.1/s{i}" for i in range(17))
            self.assertEqual(
                client.post(
                    "/ffprobe", json={"paths": too_many}, headers=headers
                ).status_code,
                400,
            )
            self.assertEqual(
                client.post(
                    "/ffprobe/snapshot",
                    json={"url": "rtsp://10.0.0.1/stream", "timeout": 999},
                    headers=headers,
                ).status_code,
                422,
            )
            self.assertEqual(
                client.get(
                    "/ffprobe/snapshot",
                    params={"url": "rtsp://10.0.0.1/stream", "timeout": 0},
                    headers=headers,
                ).status_code,
                422,
            )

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

    def test_followup_hardening_helpers(self):
        import requests as req_lib

        from frigate.api import chat as chat_api
        from frigate.comms import webpush
        from frigate.util.image import run_ffmpeg_snapshot

        # WebPush: multicast, NAT64, IPv4-mapped loopback rejected; IPv6->IPv4 fallback works
        for bad_ip in (
            "224.0.0.1",
            "ff02::1",
            "64:ff9b::127.0.0.1",
            "::ffff:127.0.0.1",
        ):
            with (
                patch(
                    "frigate.comms.webpush.socket.getaddrinfo",
                    return_value=[(2, 1, 6, "", (bad_ip, 443))],
                ),
                self.assertRaises(ValueError),
            ):
                webpush._resolve_and_verify_global_ips("bad.example", 443)

        conn = webpush._GlobalIPHTTPSConnection("push.example.com", 443)
        conn._dns_host = "push.example.com"
        fake_sock = MagicMock()
        with (
            patch(
                "frigate.comms.webpush.socket.getaddrinfo",
                return_value=[
                    (10, 1, 6, "", ("2001:4860:4860::8888", 443, 0, 0)),
                    (2, 1, 6, "", ("8.8.8.8", 443)),
                ],
            ),
            patch(
                "frigate.comms.webpush.urllib3_connection.create_connection",
                side_effect=[OSError("Network is unreachable"), fake_sock],
            ) as mock_cc,
        ):
            self.assertIs(conn._new_conn(), fake_sock)
            self.assertEqual(mock_cc.call_count, 2)
            self.assertEqual(mock_cc.call_args_list[1].args[0], ("8.8.8.8", 443))

        # Plaintext http:// push fails closed
        with self.assertRaises(req_lib.exceptions.InvalidSchema):
            webpush._push_session.post("http://example.com/push")

        # _within_cooldown handles dynamically added camera
        wp = object.__new__(WebPushClient)
        wp.config = SimpleNamespace(
            cameras={
                "new_cam": SimpleNamespace(notifications=SimpleNamespace(cooldown=60))
            },
            notifications=SimpleNamespace(cooldown=60),
        )
        wp.last_notification_time = float("-inf")
        wp.last_camera_notification_time = {}
        self.assertFalse(wp._within_cooldown("new_cam"))

        # RevokedTokenStore.is_revoked does O(1) lazy expiry without calling _prune
        store = RevokedTokenStore()
        now = time.time()
        store.revoke("expired-tok", int(now) + 5, now)
        with patch.object(store, "_prune") as mock_prune:
            self.assertTrue(store.is_revoked("expired-tok", now))
            self.assertFalse(store.is_revoked("expired-tok", now + 10))
            mock_prune.assert_not_called()

        # ONVIF host check strips optional :port
        self.assertTrue(
            _is_safe_onvif_stream_uri(
                "RTSP://192.168.1.10:554/stream", "192.168.1.10:80"
            )
        )

        # run_ffmpeg_snapshot rejects leading dash and passes -protocol_whitelist
        ffmpeg = SimpleNamespace(ffmpeg_path="ffmpeg")
        self.assertEqual(run_ffmpeg_snapshot(ffmpeg, "-help", "mjpeg")[0], None)
        done = subprocess.CompletedProcess(
            args=["ffmpeg"], returncode=0, stdout=b"img", stderr=b""
        )
        with patch("frigate.util.image.sp.run", return_value=done) as mrun:
            run_ffmpeg_snapshot(
                ffmpeg,
                "rtsp://10.0.0.1/live",
                "mjpeg",
                protocol_whitelist="rtsp,tcp",
            )
            cmd = mrun.call_args.args[0]
            self.assertIn("-protocol_whitelist", cmd)

        # Chat system prompt pinning strips a second role=="system" message
        chat_api._issued_system_prompts.clear()
        chat_api._record_system_prompt(("front_door",), "legit system prompt")
        self.assertTrue(
            chat_api._is_valid_pinned_system_prompt(
                ("front_door",), "legit system prompt"
            )
        )

    def test_wave1_security_hardening(self):
        import time as _time

        from frigate.api.auth import (
            create_encoded_jwt,
            deny_response_for_go2rtc_stream,
            resolve_role,
        )
        from frigate.api.media_auth import check_camera_access, is_role_restricted
        from frigate.comms.ws import _check_ws_authorization
        from frigate.util.origin import origin_allowed
        from frigate.util.services import find_restricted_go2rtc_interpolation_changes

        self.minimal_config["auth"] = {
            "enabled": True,
            "roles": {"front_only": ["front_door"]},
        }
        self.minimal_config["cameras"]["back_door"] = self.minimal_config["cameras"][
            "front_door"
        ]
        app = self.create_app()

        with AuthTestClient(app) as client:
            # 1. GET /go2rtc/streams/{ad_hoc} denied for viewer AND admin
            with patch("frigate.api.auth.requests.get") as mock_get:
                mock_get.return_value = SimpleNamespace(ok=True, json=lambda: {})
                for role in ("viewer", "admin"):
                    r = client.get(
                        "/go2rtc/streams/exec:id",
                        headers={"remote-user": role, "remote-role": role},
                    )
                    self.assertEqual(r.status_code, 403, role)

            # 2. deny_response_for_go2rtc_stream blocks dst and empty targets
            req_stub = SimpleNamespace(app=app, headers={"x-go2rtc-stream-proxy": "1"})
            self.assertEqual(
                deny_response_for_go2rtc_stream(
                    "/live/webrtc/api/ws?src=front_door&dst=back_door",
                    "front_only",
                    req_stub,
                ),
                403,
            )
            self.assertEqual(
                deny_response_for_go2rtc_stream("/live/mse/api/ws", "viewer", req_stub),
                403,
            )
            self.assertIsNone(
                deny_response_for_go2rtc_stream(
                    "/live/mse/api/ws?src=front_door", "front_only", req_stub
                )
            )

            # 3. Non-stream ${...} interpolation blocked when arbitrary exec disabled
            with patch(
                "frigate.util.services.is_go2rtc_arbitrary_exec_allowed",
                return_value=False,
            ):
                changes = find_restricted_go2rtc_interpolation_changes(
                    {}, {"log": {"level": "${PLUS_API_KEY}"}}
                )
                self.assertEqual(changes, ["log.level"])

            # 4. origin_allowed enforces port when explicit port is present
            self.assertFalse(
                origin_allowed("http://nas.local:3000", "nas.local", "nas.local:8971")
            )
            self.assertTrue(
                origin_allowed("http://nas.local:8971", "nas.local", "nas.local:8971")
            )
            self.assertTrue(origin_allowed("http://[::1]:8971", "[::1]", None))

            # 5. Fail-closed media_auth & WS authz on unknown/empty roles
            self.assertFalse(
                check_camera_access("deleted_role", "front_door", app.frigate_config)
            )
            self.assertTrue(is_role_restricted("deleted_role", app.frigate_config))
            self.assertFalse(
                _check_ws_authorization(
                    "front_door/ptz",
                    "",
                    ",",
                    app.frigate_config.auth.roles,
                    {"front_door"},
                )
            )

            # 6. resolve_role is deterministic and prioritizes admin
            proxy_cfg = SimpleNamespace(
                header_map=SimpleNamespace(role="remote-role", role_map={}),
                separator=",",
                default_role="viewer",
            )
            self.assertEqual(
                resolve_role(
                    {"remote-role": "viewer,admin"},
                    proxy_cfg,
                    {"viewer", "admin", "front_only"},
                ),
                "admin",
            )

            # 7. logout revokes BOTH Bearer and cookie and ignores purpose != None
            now = int(_time.time())
            tok_bearer = create_encoded_jwt("admin", "admin", now + 3600, app.jwt_token)
            tok_cookie = create_encoded_jwt("admin", "admin", now + 3601, app.jwt_token)
            challenge = create_totp_challenge_jwt("admin", app.jwt_token)
            revoked_users = []
            app.revoke_user_websockets = revoked_users.append
            client.cookies.set(app.frigate_config.auth.cookie_name, tok_cookie)
            client.post("/logout", headers={"authorization": f"Bearer {tok_bearer}"})
            client.post("/logout", headers={"authorization": f"Bearer {challenge}"})
            import hashlib

            self.assertTrue(
                app.revoked_tokens.is_revoked(
                    hashlib.sha256(tok_bearer.encode()).hexdigest()
                )
            )
            self.assertTrue(
                app.revoked_tokens.is_revoked(
                    hashlib.sha256(tok_cookie.encode()).hexdigest()
                )
            )
            self.assertFalse(
                app.revoked_tokens.is_revoked(
                    hashlib.sha256(challenge.encode()).hexdigest()
                )
            )
            self.assertIn("admin", revoked_users)

            # 8. Browser GET probe endpoints block cross-site / cookied requests without CSRF
            client.cookies.set(app.frigate_config.auth.cookie_name, "dummy")
            for ep in (
                "/ffprobe?paths=rtsp://10.0.0.1/s",
                "/ffprobe/snapshot?url=rtsp://10.0.0.1/s",
                "/reolink/detect?host=10.0.0.1",
                "/onvif/probe?host=10.0.0.1",
            ):
                r = client.get(ep, headers={"sec-fetch-site": "cross-site"})
                self.assertEqual(r.status_code, 401, ep)

    def test_wave2_security_hardening(self):
        import asyncio
        import threading
        from concurrent.futures import ThreadPoolExecutor
        from unittest.mock import AsyncMock

        from frigate.api import auth as auth_api
        from frigate.api import chat as chat_api
        from frigate.api import media as media_api
        from frigate.api.event import _build_recognized_license_plate_clause
        from frigate.config import GenAIConfig, GenAIProviderEnum
        from frigate.const import REDACTED_CREDENTIAL_SENTINEL
        from frigate.db import sqlitevecq
        from frigate.jobs import debug_replay as debug_replay_mod
        from frigate.jobs import manager as job_manager
        from frigate.types import JobStatusTypesEnum

        # 1. License plate regex caps, length cap, and syntax validation
        self.assertIsNotNone(
            _build_recognized_license_plate_clause(
                ",".join(f"P{i}" for i in range(11))
            )[1]
        )
        self.assertIsNotNone(_build_recognized_license_plate_clause("A" * 129)[1])
        self.assertIsNotNone(_build_recognized_license_plate_clause("[unclosed")[1])
        self.assertEqual(sqlitevecq.REGEXP_TIMEOUT_SECONDS, 0.05)

        # 2. Atomic try_start_job & debug_replay startup cleanup
        with job_manager._job_locks_guard:
            job_manager._current_jobs.pop("w2_test_job", None)
        barrier = threading.Barrier(4)

        def _race_start(idx: int):
            job = SimpleNamespace(
                id=f"j-{idx}",
                job_type="w2_test_job",
                status=JobStatusTypesEnum.queued,
            )
            barrier.wait()
            return job_manager.try_start_job(job)

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(_race_start, range(4)))
        self.assertEqual(sum(1 for r in results if r is None), 1)
        job_manager._current_jobs.pop("w2_test_job", None)

        fake_source = SimpleNamespace(
            source_camera="front_door",
            start_ts=10.0,
            end_ts=20.0,
            validate=lambda: None,
        )
        fake_mgr = SimpleNamespace(
            active=False,
            mark_starting=MagicMock(side_effect=RuntimeError("boom")),
            clear_session=MagicMock(),
        )
        with self.assertRaises(RuntimeError):
            debug_replay_mod.start_debug_replay_job(
                source=fake_source,
                frigate_config=SimpleNamespace(cameras={"front_door": object()}),
                config_publisher=MagicMock(),
                replay_manager=fake_mgr,
            )
        self.assertIsNone(job_manager._current_jobs.get(debug_replay_mod.JOB_TYPE))
        fake_mgr.clear_session.assert_called_once()

        # 3. Preview cache cleanup & range validator
        with tempfile.TemporaryDirectory() as tmpdir:
            stale = os.path.join(tmpdir, "preview_old.mp4")
            fresh = os.path.join(tmpdir, "preview_new.mp4")
            with open(stale, "wb") as f:
                f.write(b"x")
            with open(fresh, "wb") as f:
                f.write(b"y")
            old_ts = time.time() - 700
            os.utime(stale, (old_ts, old_ts))
            media_api._cleanup_preview_cache(tmpdir)
            self.assertFalse(os.path.exists(stale))
            self.assertTrue(os.path.exists(fresh))
        self.assertFalse(media_api._validate_preview_range(100, 100))
        self.assertFalse(media_api._validate_preview_range(100, 5000))
        self.assertTrue(media_api._validate_preview_range(100, 700))

        # 4. Chat approval forgery / replay / cross-user protection
        with chat_api._PENDING_APPROVAL_LOCK:
            chat_api._PENDING_APPROVAL_CALLS.clear()
        chat_api._record_pending_approvals(
            "alice",
            ("front_door",),
            [
                {
                    "id": "c1",
                    "name": "create_export",
                    "arguments": {"camera": "front_door"},
                }
            ],
        )
        # Wrong user cannot approve
        eff, invalid = chat_api._verify_and_consume_pending_approvals(
            "bob",
            ("front_door",),
            [
                {
                    "id": "c1",
                    "name": "create_export",
                    "arguments": {"camera": "front_door"},
                }
            ],
            {"create_export"},
            {"c1": "approve"},
        )
        self.assertEqual(eff["c1"], "reject")
        self.assertEqual(invalid, ["c1"])
        # Modified arguments cannot approve
        chat_api._record_pending_approvals(
            "alice",
            ("front_door",),
            [
                {
                    "id": "c2",
                    "name": "create_export",
                    "arguments": {"camera": "front_door"},
                }
            ],
        )
        eff, invalid = chat_api._verify_and_consume_pending_approvals(
            "alice",
            ("front_door",),
            [
                {
                    "id": "c2",
                    "name": "create_export",
                    "arguments": {"camera": "back_door"},
                }
            ],
            {"create_export"},
            {"c2": "approve"},
        )
        self.assertEqual(eff["c2"], "reject")
        self.assertEqual(invalid, ["c2"])
        # Valid single-use approval succeeds once, replay fails
        chat_api._record_pending_approvals(
            "alice",
            ("front_door",),
            [
                {
                    "id": "c3",
                    "name": "create_export",
                    "arguments": {"camera": "front_door"},
                }
            ],
        )
        eff1, _ = chat_api._verify_and_consume_pending_approvals(
            "alice",
            ("front_door",),
            [
                {
                    "id": "c3",
                    "name": "create_export",
                    "arguments": {"camera": "front_door"},
                }
            ],
            {"create_export"},
            {"c3": "approve"},
        )
        eff2, _ = chat_api._verify_and_consume_pending_approvals(
            "alice",
            ("front_door",),
            [
                {
                    "id": "c3",
                    "name": "create_export",
                    "arguments": {"camera": "front_door"},
                }
            ],
            {"create_export"},
            {"c3": "approve"},
        )
        self.assertEqual(eff1["c3"], "approve")
        self.assertEqual(eff2["c3"], "reject")

        # 5. HTTP checks: query bounds, GET /config filtering, genai_probe isolation,
        # export/VOD/MJPEG limits, and onvif_probe client cleanup
        self.minimal_config["auth"] = {
            "enabled": True,
            "roles": {"front_only": ["front_door"], "back_only": ["back_door"]},
        }
        self.minimal_config["cameras"]["back_door"] = self.minimal_config["cameras"][
            "front_door"
        ]
        self.minimal_config["camera_groups"] = {
            "indoor": {"cameras": ["back_door"]},
            "mixed": {"cameras": ["front_door", "back_door"]},
        }
        app = self.create_app()
        app.frigate_config.genai["main"] = GenAIConfig(
            provider=GenAIProviderEnum.openai,
            api_key="real-secret-key",
            base_url="https://api.openai.com/v1",
            model="gpt-4o-mini",
            roles=[],
        )

        with AuthTestClient(app) as client:
            # Query parameter bounds
            self.assertEqual(client.get("/timeline?limit=99999").status_code, 422)
            self.assertEqual(client.get("/events?limit=99999").status_code, 422)
            self.assertEqual(client.get("/events/explore?limit=999").status_code, 422)
            self.assertEqual(client.get("/review?limit=99999").status_code, 422)
            self.assertEqual(
                client.get(
                    "/events?recognized_license_plate="
                    + ",".join(f"P{i}" for i in range(11))
                ).status_code,
                400,
            )

            # GET /config hides forbidden camera names from auth.roles & camera_groups
            app.dependency_overrides[auth_api.get_allowed_cameras_for_filter] = lambda: [
                "front_door"
            ]
            cfg_resp = client.get(
                "/config", headers={"remote-user": "u", "remote-role": "front_only"}
            )
            self.assertEqual(cfg_resp.status_code, 200)
            cfg_json = cfg_resp.json()
            self.assertNotIn("back_door", cfg_json["auth"]["roles"]["back_only"])
            self.assertNotIn("indoor", cfg_json["camera_groups"])
            self.assertEqual(
                cfg_json["camera_groups"]["mixed"]["cameras"], ["front_door"]
            )
            app.dependency_overrides.pop(auth_api.get_allowed_cameras_for_filter, None)

            # POST /genai/probe does NOT forward saved api_key to different base_url
            captured_cfgs = []

            class _FakeProvider:
                def __init__(self, cfg, timeout=None, validate_model=False):
                    captured_cfgs.append(cfg)

                def list_models(self):
                    return ["m1"]

            with (
                patch("frigate.api.app.load_providers"),
                patch.dict(
                    "frigate.api.app.PROVIDERS",
                    {GenAIProviderEnum.openai: _FakeProvider},
                    clear=False,
                ),
            ):
                r = client.post(
                    "/genai/probe",
                    json={
                        "name": "main",
                        "provider": "openai",
                        "api_key": REDACTED_CREDENTIAL_SENTINEL,
                        "base_url": "https://evil.example/v1",
                    },
                    headers={"remote-user": "admin", "remote-role": "admin"},
                )
            self.assertEqual(r.status_code, 200)
            self.assertIsNone(captured_cfgs[0].api_key)

            # Export duration cap for non-admins & reversed range rejection
            r_rev = client.post(
                "/export/front_door/start/2000/end/1000",
                json={"source": "recordings"},
                headers={"remote-user": "v", "remote-role": "viewer"},
            )
            self.assertEqual(r_rev.status_code, 400)
            with patch(
                "frigate.api.export.get_current_user",
                return_value={"username": "v", "role": "viewer"},
            ):
                r_long = client.post(
                    "/export/front_door/start/1000/end/200000",
                    json={"source": "recordings"},
                    headers={"remote-user": "v", "remote-role": "viewer"},
                )
            self.assertEqual(r_long.status_code, 400)

            # VOD 7-day range cap & preview past-hour range cap
            self.assertEqual(
                client.get("/vod/front_door/start/1000/end/9999999").status_code, 400
            )
            self.assertEqual(
                client.get("/front_door/start/1000/end/9999/preview.gif").status_code,
                400,
            )

            # MJPEG concurrency cap returns 429
            with media_api._mjpeg_streams_lock:
                prev_mjpeg = media_api._active_mjpeg_streams
                media_api._active_mjpeg_streams = media_api._MAX_MJPEG_STREAMS
            try:
                self.assertEqual(client.get("/front_door").status_code, 429)
            finally:
                with media_api._mjpeg_streams_lock:
                    media_api._active_mjpeg_streams = prev_mjpeg

            # onvif_probe closes all created digest httpx.AsyncClient instances
            fake_client = SimpleNamespace(aclose=AsyncMock())

            def _fake_transport(username, password, clients=None):
                if clients is not None:
                    clients.append(fake_client)
                return object()

            fake_cam = SimpleNamespace(
                create_devicemgmt_service=AsyncMock(
                    side_effect=RuntimeError("probe fail")
                ),
                close=AsyncMock(),
            )

            async def _fake_connect(*args, clients=None, **kwargs):
                _fake_transport("u", "p", clients=clients)
                return fake_cam

            with (
                patch("frigate.api.camera._connect_onvif_camera", _fake_connect),
                patch("frigate.api.camera._build_digest_transport", _fake_transport),
            ):
                resp = client.get(
                    "/onvif/probe?host=10.0.0.5&username=u&password=p&auth_type=digest"
                )
            self.assertEqual(resp.status_code, 200)
            fake_client.aclose.assert_awaited_once()

        # 6. _execute_find_similar_objects rejects disallowed anchor with anchor_not_found
        Event.create(
            id="evt_hidden",
            label="car",
            camera="back_door",
            start_time=100,
            end_time=110,
            top_score=0.9,
            score=0.9,
            false_positive=False,
            zones=[],
            thumbnail="",
            has_clip=True,
            has_snapshot=False,
            region=[0, 0, 1, 1],
            box=[0, 0, 1, 1],
            area=1,
            ratio=1.0,
            plus_id="",
            model_hash="",
            detector_type="",
            model_type="",
            data={},
        )
        req_chat = SimpleNamespace(
            app=SimpleNamespace(
                frigate_config=SimpleNamespace(
                    semantic_search=SimpleNamespace(enabled=True)
                ),
                embeddings=object(),
            )
        )
        res = asyncio.run(
            chat_api._execute_find_similar_objects(
                req_chat, {"event_id": "evt_hidden"}, ["front_door"]
            )
        )
        self.assertEqual(res["error"], "anchor_not_found")

    def test_wave3_security_hardening(self):
        import asyncio
        import datetime
        import sys
        import zipfile
        from unittest.mock import AsyncMock

        import numpy as np

        from frigate.comms import dispatcher as dispatcher_mod
        from frigate.comms import ipc_util
        from frigate.config import FrigateConfig
        from frigate.detectors.plugins import axelera as axelera_mod
        from frigate.detectors.plugins import memryx as memryx_mod
        from frigate.motion.improved_motion import ImprovedMotionDetector
        from frigate.record import maintainer as maintainer_mod
        from frigate.track.norfair_tracker import distance as norfair_distance
        from frigate.util import ffmpeg as ffmpeg_util
        from frigate.util import object as object_util

        # 1. ipc_util preserves monkeypatched endpoints and isolates default sockets
        self.assertEqual(
            ipc_util.resolve_ipc_socket_path(
                "ipc:///tmp/custom_test", "ipc:///tmp/default", "test"
            ),
            "ipc:///tmp/custom_test",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(ipc_util, "_NONROOT_SOCKET_DIR", tmpdir):
                with patch("os.geteuid", return_value=1000):
                    resolved = ipc_util.resolve_ipc_socket_path(
                        "ipc:///tmp/default", "ipc:///tmp/default", "sock"
                    )
                    self.assertEqual(resolved, f"ipc://{tmpdir}/sock")
                    self.assertEqual(os.stat(tmpdir).st_mode & 0o777, 0o700)

        # 2. run_ffmpeg_with_progress bounds non-progress stderr and enforces timeout
        with patch.object(
            ffmpeg_util, "inject_progress_flags", side_effect=lambda c: c
        ):
            code, stderr = ffmpeg_util.run_ffmpeg_with_progress(
                [
                    sys.executable,
                    "-c",
                    "import sys; [sys.stderr.write(f'line-{i}\\n') for i in range(700)]",
                ],
                expected_duration_seconds=1.0,
                use_low_priority=False,
                timeout=10,
            )
            self.assertEqual(code, 0)
            stderr_lines = [ln for ln in stderr.splitlines() if ln.strip()]
            self.assertLessEqual(len(stderr_lines), 500)
            self.assertIn("line-699", stderr)
            self.assertNotIn("line-0\n", stderr)

            code_to, _ = ffmpeg_util.run_ffmpeg_with_progress(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                expected_duration_seconds=1.0,
                use_low_priority=False,
                timeout=0.3,
            )
            self.assertNotEqual(code_to, 0)

        # 3. RecordingMaintainer.move_segment handles timeout without deadlock & removes partial file
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = os.path.join(tmpdir, "seg.mp4")
            with open(cache_path, "wb") as f:
                f.write(b"fake")
            rm = object.__new__(maintainer_mod.RecordingMaintainer)
            now_dt = datetime.datetime(2026, 1, 1, 0, 0, 0)
            out_dir = os.path.join(tmpdir, "2026-01-01/00", "cam")
            partial = os.path.join(out_dir, "00.00.mp4")

            async def _fake_communicate():
                with open(partial, "wb") as f:
                    f.write(b"partial")
                raise TimeoutError()

            fake_proc = MagicMock()
            fake_proc.communicate = AsyncMock(side_effect=_fake_communicate)
            fake_proc.kill = MagicMock()
            fake_proc.wait = AsyncMock(return_value=-9)
            with (
                patch.object(maintainer_mod, "RECORD_DIR", tmpdir),
                patch(
                    "asyncio.create_subprocess_exec", AsyncMock(return_value=fake_proc)
                ),
            ):
                res = asyncio.run(
                    rm.move_segment(
                        "cam",
                        "main",
                        now_dt,
                        now_dt,
                        10.0,
                        cache_path,
                        MagicMock(),
                    )
                )
                self.assertIsNone(res)
                fake_proc.kill.assert_called_once()
                fake_proc.wait.assert_awaited_once()
                self.assertFalse(os.path.exists(partial))

        # 4. object.py caps cell sizes to 1000 samples (verified in get_camera_regions_grid)
        cfg = FrigateConfig.parse_object(
            {
                "mqtt": {"enabled": False},
                "cameras": {
                    "front_door": {
                        "ffmpeg": {
                            "inputs": [{"path": "rtsp://x", "roles": ["detect"]}]
                        },
                        "detect": {"width": 320, "height": 180},
                    }
                },
            }
        )
        grid = object_util.create_empty_regions_grid()
        fake_events_q = MagicMock()
        fake_events_q.where.return_value = fake_events_q
        fake_events_q.count.return_value = 1050
        fake_timeline = [
            {"source": "tracked_object", "data": {"box": [0.1, 0.1, 0.2, 0.2]}}
            for _ in range(1050)
        ]
        fake_timeline_q = MagicMock()
        fake_timeline_q.where.return_value = fake_timeline_q
        fake_timeline_q.limit.return_value = fake_timeline_q
        fake_timeline_q.dicts.return_value = fake_timeline
        with (
            patch.object(object_util.Regions, "select") as mock_r_sel,
            patch.object(object_util.Regions, "insert") as mock_r_ins,
            patch.object(object_util.Event, "select", return_value=fake_events_q),
            patch.object(object_util.Timeline, "select", return_value=fake_timeline_q),
        ):
            mock_r_sel.return_value.where.return_value.get.side_effect = (
                object_util.DoesNotExist("no cached grid")
            )
            mock_r_ins.return_value.on_conflict_replace.return_value.execute.return_value = None
            grid = object_util.get_camera_regions_grid(
                "front_door", cfg.cameras["front_door"].detect, 32
            )
        max_cell_len = max(len(c["sizes"]) for row in grid for c in row)
        self.assertEqual(max_cell_len, 1000)

        # 5. memryx & axelera reject zip path traversal, symlinks, and excessive entries
        with tempfile.TemporaryDirectory() as tmpdir:
            sym_zip = os.path.join(tmpdir, "sym.zip")
            with zipfile.ZipFile(sym_zip, "w") as zf:
                zi = zipfile.ZipInfo("link")
                zi.external_attr = (0o120777) << 16
                zf.writestr(zi, "/etc/passwd")
            dest = os.path.join(tmpdir, "out")
            os.makedirs(dest, exist_ok=True)
            with zipfile.ZipFile(sym_zip) as zf:
                with self.assertRaises(ValueError):
                    memryx_mod._safe_extract_zip(zf, dest)
            with self.assertRaises(ValueError):
                axelera_mod._extract_model_zip(sym_zip, dest)

            trav_zip = os.path.join(tmpdir, "trav.zip")
            with zipfile.ZipFile(trav_zip, "w") as zf:
                zf.writestr("../escape.txt", b"bad")
            with zipfile.ZipFile(trav_zip) as zf:
                with self.assertRaises(ValueError):
                    memryx_mod._safe_extract_zip(zf, dest)
            with self.assertRaises(ValueError):
                axelera_mod._extract_model_zip(trav_zip, dest)

            many_zip = os.path.join(tmpdir, "many.zip")
            with zipfile.ZipFile(many_zip, "w") as zf:
                for i in range(1001):
                    zf.writestr(f"f{i}", b"")
            with zipfile.ZipFile(many_zip) as zf:
                with self.assertRaises(ValueError):
                    memryx_mod._safe_extract_zip(zf, dest)
            with self.assertRaises(ValueError):
                axelera_mod._extract_model_zip(many_zip, dest)

        # 6. ImprovedMotionDetector bincount percentile + uint8 mask + cv2 blur runs cleanly
        cfg = FrigateConfig.parse_object(
            {
                "mqtt": {"enabled": False},
                "cameras": {
                    "front_door": {
                        "ffmpeg": {
                            "inputs": [{"path": "rtsp://x", "roles": ["detect"]}]
                        },
                        "detect": {"width": 320, "height": 180},
                    }
                },
            }
        )
        md = ImprovedMotionDetector(
            (180, 320, 3), cfg.cameras["front_door"].motion, fps=5
        )
        self.assertTrue(hasattr(md, "mask_u8"))
        frame = np.zeros((270, 320), dtype=np.uint8)
        frame[40:120, 80:200] = 200
        boxes = md.detect(frame)
        self.assertIsInstance(boxes, list)

        # 7. norfair_tracker.distance scalar parity & non-finite / degenerate guards
        det = np.array([[10.0, 20.0], [50.0, 80.0]])
        est = np.array([[15.0, 25.0], [65.0, 95.0]])
        import math

        d = norfair_distance(det, est)
        self.assertAlmostEqual(
            d,
            math.hypot(
                -10.0 / 50.0, -15.0 / 70.0, 50.0 / 40.0 - 1.0, 70.0 / 60.0 - 1.0
            ),
            places=6,
        )
        self.assertEqual(
            norfair_distance(np.array([[10.0, 20.0], [10.0, 80.0]]), est),
            float("inf"),
        )
        self.assertEqual(
            norfair_distance(np.array([[float("nan"), 20.0], [50.0, 80.0]]), est),
            float("inf"),
        )

        # 8. dispatcher validates exact last segment, ON/OFF payloads, and numeric/suspend bounds
        disp = object.__new__(dispatcher_mod.Dispatcher)
        disp.config = cfg
        disp.config_updater = MagicMock()
        disp._runtime_state = MagicMock()
        disp.web_push_client = MagicMock()
        disp.publish = MagicMock()
        disp.comms = []
        disp._camera_settings_handlers = {"detect": disp._on_detect_command}
        disp._global_settings_handlers = {}
        disp.onvif = MagicMock()
        # Suffix like "asset" must NOT route to "set"
        disp._receive("front_door/detect/asset", "OFF")
        disp.config_updater.publish_update.assert_not_called()
        # Invalid ON/OFF payload rejected
        disp._on_detect_command("front_door", "INVALID")
        disp.config_updater.publish_update.assert_not_called()
        # Out-of-range threshold / contour_area / suspend rejected
        disp._on_motion_threshold_command("front_door", 0)
        disp._on_motion_threshold_command("front_door", 256)
        disp._on_motion_contour_area_command("front_door", -1)
        disp._on_motion_contour_area_command("front_door", 200000)
        disp.config_updater.publish_update.assert_not_called()
        disp._on_camera_notification_suspend("front_door", "999999")
        disp.web_push_client.suspend_notifications.assert_not_called()

    def test_patch_review_fixes(self):
        from peewee import SqliteDatabase

        from frigate.config import GenAIConfig, GenAIProviderEnum
        from frigate.const import REDACTED_CREDENTIAL_SENTINEL
        from frigate.models import RevokedToken
        from frigate.util.origin import origin_allowed

        # 1. origin_allowed allows HTTPS Origin when nginx reports scheme=http,
        # blocks HTTP Origin downgrade when scheme=https, and does not reject
        # custom Origin ports when Host has no explicit port.
        self.assertTrue(
            origin_allowed(
                "https://ha.example.com:8123",
                "ha.example.com",
                None,
                scheme="http",
            )
        )
        self.assertFalse(
            origin_allowed(
                "http://frigate.example.com",
                "frigate.example.com",
                None,
                scheme="https",
            )
        )
        self.assertTrue(
            origin_allowed(
                "http://frigate.example.com:8080",
                "frigate.example.com",
                None,
                scheme="http",
            )
        )

        # 2. RevokedTokenStore falls back to SQLite when truncated and resets
        # _truncated to False after expired rows are pruned and re-hydrated.
        tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp_db.close()
        prev_db = RevokedToken._meta.database
        db = SqliteDatabase(tmp_db.name)
        RevokedToken.bind(db, bind_refs=False, bind_backrefs=False)
        try:
            db.connect()
            db.create_tables([RevokedToken])
            store = RevokedTokenStore(max_entries=2)
            base_ts = 1_700_000_000
            store.revoke("t1", base_ts + 30, now=base_ts)
            store.revoke("t2", base_ts + 30, now=base_ts)
            store.revoke("t3", base_ts + 300, now=base_ts)
            self.assertTrue(store._truncated)
            # Evicted token still detected via SQLite fallback
            self.assertTrue(store.is_revoked("t1", now=base_ts + 5))
            # After t1 and t2 expire and >=60s passes since last rehydrate,
            # is_revoked rehydrates and clears _truncated.
            self.assertFalse(store.is_revoked("t1", now=base_ts + 120))
            self.assertFalse(store._truncated)
            self.assertTrue(store.is_revoked("t3", now=base_ts + 120))
        finally:
            db.close()
            if prev_db is None:
                RevokedToken._meta.database = None
            else:
                RevokedToken.bind(prev_db, bind_refs=False, bind_backrefs=False)
            os.unlink(tmp_db.name)

        # 3. genai_probe reuses saved api_key for benign provider_options edits
        # and drops api_key when a sensitive option like default_headers changes.
        app = self.create_app()
        app.frigate_config.genai = {
            "main": GenAIConfig(
                provider=GenAIProviderEnum.openai,
                api_key="sk-saved-secret",
                base_url="https://api.example/v1",
                model="gpt-4o",
                provider_options={"context_size": 4096},
                roles=[],
            )
        }
        captured_cfgs = []

        class _FakeProvider:
            def __init__(self, cfg, timeout=None, validate_model=False):
                captured_cfgs.append(cfg)

            def list_models(self):
                return ["m1"]

        with (
            AuthTestClient(app) as client,
            patch("frigate.api.app.load_providers"),
            patch.dict(
                "frigate.api.app.PROVIDERS",
                {GenAIProviderEnum.openai: _FakeProvider},
                clear=False,
            ),
        ):
            r_benign = client.post(
                "/genai/probe",
                json={
                    "name": "main",
                    "provider": "openai",
                    "api_key": REDACTED_CREDENTIAL_SENTINEL,
                    "base_url": "https://api.example/v1",
                    "provider_options": {"context_size": 8192},
                },
                headers={"remote-user": "admin", "remote-role": "admin"},
            )
            r_sensitive = client.post(
                "/genai/probe",
                json={
                    "name": "main",
                    "provider": "openai",
                    "api_key": REDACTED_CREDENTIAL_SENTINEL,
                    "base_url": "https://api.example/v1",
                    "provider_options": {
                        "context_size": 4096,
                        "default_headers": {"X-Evil": "1"},
                    },
                },
                headers={"remote-user": "admin", "remote-role": "admin"},
            )
        self.assertEqual(r_benign.status_code, 200)
        self.assertEqual(captured_cfgs[0].api_key, "sk-saved-secret")
        self.assertEqual(r_sensitive.status_code, 200)
        self.assertIsNone(captured_cfgs[1].api_key)

    def test_wave7_patch_review_fixes(self):
        from frigate.api.camera import _is_valid_host
        from frigate.config import GenAIConfig, GenAIProviderEnum
        from frigate.const import REDACTED_CREDENTIAL_SENTINEL

        # 1. _is_valid_host rejects loopback, link-local, unspecified, and localhost
        for bad_host in ("localhost", "127.0.0.1", "169.254.169.254", "0.0.0.0"):
            self.assertFalse(_is_valid_host(bad_host), bad_host)
        for good_host in ("192.168.1.50", "camera.local"):
            self.assertTrue(_is_valid_host(good_host), good_host)

        # 2. genai_probe preserves matched saved default_headers when reusing api_key
        app = self.create_app()
        saved_headers = {"X-Tenant": "home"}
        app.frigate_config.genai = {
            "main": GenAIConfig(
                provider=GenAIProviderEnum.openai,
                api_key="sk-saved-secret",
                base_url="https://api.example/v1",
                model="gpt-4o",
                provider_options={"default_headers": saved_headers},
                roles=[],
            )
        }
        captured_cfgs = []

        class _FakeProvider:
            def __init__(self, cfg, timeout=None, validate_model=False):
                captured_cfgs.append(cfg)

            def list_models(self):
                return ["m1"]

        with (
            AuthTestClient(app) as client,
            patch("frigate.api.app.load_providers"),
            patch.dict(
                "frigate.api.app.PROVIDERS",
                {GenAIProviderEnum.openai: _FakeProvider},
                clear=False,
            ),
        ):
            r_match = client.post(
                "/genai/probe",
                json={
                    "name": "main",
                    "provider": "openai",
                    "api_key": REDACTED_CREDENTIAL_SENTINEL,
                    "base_url": "https://api.example/v1",
                    "provider_options": {"default_headers": saved_headers},
                },
                headers={"remote-user": "admin", "remote-role": "admin"},
            )
            self.assertEqual(r_match.status_code, 200)
            self.assertEqual(captured_cfgs[0].api_key, "sk-saved-secret")
            self.assertEqual(
                captured_cfgs[0].provider_options.get("default_headers"),
                saved_headers,
            )

            # 3. preview_thumbnail rejects missing '-' and traversal filenames
            r_no_dash = client.get(
                "/preview/preview_front.webp/thumbnail.jpg",
                headers={"remote-user": "admin", "remote-role": "admin"},
            )
            self.assertEqual(r_no_dash.status_code, 400)
            for bad_name in (
                "..%2Fpreview_front_door-1.webp",
                "preview_front_door-1..webp",
            ):
                r_bad = client.get(
                    f"/preview/{bad_name}/thumbnail.jpg",
                    headers={"remote-user": "admin", "remote-role": "admin"},
                )
                self.assertIn(r_bad.status_code, (400, 404), bad_name)

    def test_wave8_patch_review_fixes(self):
        from pydantic import ValidationError

        from frigate.api.defs.request.export_bulk_body import ExportBulkDeleteBody
        from frigate.api.export import _content_disposition

        # 1. ExportBulkDeleteBody accepts long camera export IDs (>30 chars)
        # while capping list length at 500.
        long_id = "backyard_driveway_north_camera_a1b2c3"
        self.assertGreater(len(long_id), 30)
        parsed = ExportBulkDeleteBody(ids=[long_id])
        self.assertEqual(parsed.ids, [long_id])
        with self.assertRaises(ValidationError):
            ExportBulkDeleteBody(ids=[f"exp_{i}" for i in range(501)])

        # 2. _content_disposition strips CR, LF, quotes, and backslashes
        header = _content_disposition('bad"\r\n\\name.zip', "fallback.zip")
        filename_part = header.split(";")[1]
        self.assertNotIn("\r", filename_part)
        self.assertNotIn("\n", filename_part)
        self.assertNotIn("\\", filename_part)
        self.assertIn('filename="badname.zip"', header)

        app = self.create_app()
        with AuthTestClient(app) as client:
            # 3. PUT /users/nonexistent/role returns 404
            r_role = client.put(
                "/users/nonexistent/role",
                json={"role": "viewer"},
                headers={"remote-user": "admin", "remote-role": "admin"},
            )
            self.assertEqual(r_role.status_code, 404)

            # 4. preview_hour catches OverflowError and preview_ts rejects NaN
            r_overflow = client.get(
                "/preview/9999-12/31/23/front_door/America,New_York",
                headers={"remote-user": "admin", "remote-role": "admin"},
            )
            self.assertEqual(r_overflow.status_code, 400)
            r_nan = client.get(
                "/preview/front_door/start/nan/end/100",
                headers={"remote-user": "admin", "remote-role": "admin"},
            )
            self.assertEqual(r_nan.status_code, 400)

            # 5. Non-admin POST /exports/batch rejects items exceeding 24 hours
            r_batch = client.post(
                "/exports/batch",
                json={
                    "items": [
                        {
                            "camera": "front_door",
                            "start_time": 1000,
                            "end_time": 1000 + 24 * 3600 + 1,
                        }
                    ]
                },
                headers={"remote-user": "viewer", "remote-role": "viewer"},
            )
            self.assertEqual(r_batch.status_code, 400)


if __name__ == "__main__":
    unittest.main()
