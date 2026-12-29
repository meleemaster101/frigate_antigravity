"""Targeted unit tests for security and performance hardening fixes."""

import io
import os
import queue
import shutil
import tempfile
import time
import types
import unittest
import zipfile
from unittest.mock import MagicMock, patch

import numpy as np

from frigate.api.auth import (
    MAX_FIRST_LOAD_SEEN,
    _first_load_seen,
    _is_existing_go2rtc_stream,
    _sanitize_ingress_path,
    invalidate_go2rtc_streams_cache,
)
from frigate.api.chat import (
    _is_valid_pinned_system_prompt,
    _issued_system_prompts,
    _record_system_prompt,
)
from frigate.api.media import MAX_CLIP_DURATION_SECONDS, MAX_CLIP_PADDING_SECONDS
from frigate.api.media_auth import check_camera_access
from frigate.api.notification import MAX_NOTIFICATION_TOKENS_PER_USER
from frigate.config import FrigateConfig
from frigate.config.config import RuntimeMotionConfig
from frigate.detectors.plugins.memryx import _safe_extract_zip
from frigate.models import Event, ReviewSegment, User
from frigate.motion.improved_motion import ImprovedMotionDetector
from frigate.object_detection.util import RequestStore
from frigate.test.http_api.base_http_test import AuthTestClient, BaseTestHttp


class TestSecurityAndPerfHelpers(unittest.TestCase):
    def test_sanitize_ingress_path(self):
        self.assertEqual(_sanitize_ingress_path(""), "")
        self.assertEqual(_sanitize_ingress_path("/frigate"), "/frigate")
        self.assertEqual(
            _sanitize_ingress_path("/api/hassio_ingress/abc123/"),
            "/api/hassio_ingress/abc123",
        )
        self.assertEqual(_sanitize_ingress_path("//evil.com"), "")
        self.assertEqual(_sanitize_ingress_path("https://evil.com"), "")
        self.assertEqual(_sanitize_ingress_path('/a";alert(1);//'), "")
        self.assertEqual(_sanitize_ingress_path("/../etc"), "")

    def test_check_camera_access_denies_none_role(self):
        config = FrigateConfig(
            mqtt={"host": "mqtt"},
            cameras={
                "front_door": {
                    "ffmpeg": {
                        "inputs": [
                            {"path": "rtsp://10.0.0.1:554/video", "roles": ["detect"]}
                        ]
                    },
                    "detect": {"height": 1080, "width": 1920, "fps": 5},
                }
            },
        )
        self.assertFalse(check_camera_access("none", "front_door", config))

    def test_safe_extract_zip_rejects_traversal_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("../escape.txt", "bad")
            buf.seek(0)
            with zipfile.ZipFile(buf, "r") as zf:
                with self.assertRaises(ValueError):
                    _safe_extract_zip(zf, tmpdir)

            buf2 = io.BytesIO()
            with zipfile.ZipFile(buf2, "w") as zf:
                info = zipfile.ZipInfo("link")
                info.create_system = 3
                info.external_attr = 0o120777 << 16
                zf.writestr(info, "/etc/passwd")
            buf2.seek(0)
            with zipfile.ZipFile(buf2, "r") as zf:
                with self.assertRaises(ValueError):
                    _safe_extract_zip(zf, tmpdir)

            buf3 = io.BytesIO()
            with zipfile.ZipFile(buf3, "w") as zf:
                zf.writestr("sub/model.dfp", b"ok")
            buf3.seek(0)
            with zipfile.ZipFile(buf3, "r") as zf:
                _safe_extract_zip(zf, tmpdir)
            self.assertTrue(os.path.isfile(os.path.join(tmpdir, "sub", "model.dfp")))

    def test_request_store_bounded_queue(self):
        store = RequestStore(maxsize=2)
        arr = np.zeros((1, 1), dtype=np.uint8)
        store.put(arr)
        store.put(arr)
        with self.assertRaises(queue.Full):
            store.input_queue.put_nowait((99, arr))

    def test_go2rtc_streams_cache_and_invalidation(self):
        config = FrigateConfig(
            mqtt={"host": "mqtt"},
            cameras={
                "front_door": {
                    "ffmpeg": {
                        "inputs": [
                            {"path": "rtsp://10.0.0.1:554/video", "roles": ["detect"]}
                        ]
                    },
                    "detect": {"height": 1080, "width": 1920, "fps": 5},
                }
            },
        )
        app = types.SimpleNamespace(frigate_config=config)
        req = types.SimpleNamespace(app=app, headers={})
        resp = MagicMock(ok=True)
        resp.json.return_value = {"dynamic_cam": {}}
        with patch("frigate.api.auth.requests.get", return_value=resp) as mock_get:
            self.assertTrue(_is_existing_go2rtc_stream(req, "dynamic_cam"))
            self.assertTrue(_is_existing_go2rtc_stream(req, "dynamic_cam"))
            self.assertFalse(_is_existing_go2rtc_stream(req, "missing_cam"))
            self.assertEqual(mock_get.call_count, 1)
            invalidate_go2rtc_streams_cache(app)
            self.assertTrue(_is_existing_go2rtc_stream(req, "dynamic_cam"))
            self.assertEqual(mock_get.call_count, 2)

    def test_chat_system_prompt_pinning_scope(self):
        _issued_system_prompts.clear()
        _record_system_prompt(("front_door",), "server prompt A")
        self.assertTrue(
            _is_valid_pinned_system_prompt(("front_door",), "server prompt A")
        )
        self.assertFalse(
            _is_valid_pinned_system_prompt(("front_door", "garage"), "server prompt A")
        )
        self.assertFalse(
            _is_valid_pinned_system_prompt(("front_door",), "attacker prompt")
        )

    def test_improved_motion_contrast_lut_matches_reference(self):
        cfg = RuntimeMotionConfig(
            enabled=True,
            threshold=30,
            improve_contrast=True,
            frame_height=64,
        )
        det = ImprovedMotionDetector((64, 64), cfg, fps=5)
        rng = np.random.default_rng(0)
        frame = rng.integers(20, 220, size=(64, 64), dtype=np.uint8)
        det.detect(frame)
        self.assertIsNotNone(det._contrast_lut)
        avg_min, avg_max = np.mean(det.contrast_values, axis=0)
        ref = (
            ((np.clip(frame, avg_min, avg_max) - avg_min) / (avg_max - avg_min)) * 255
        ).astype(np.uint8)
        import cv2

        lut_out = cv2.LUT(frame, det._contrast_lut)
        np.testing.assert_array_equal(lut_out, ref)

    def test_first_load_seen_cap(self):
        self.assertGreaterEqual(MAX_FIRST_LOAD_SEEN, 1000)
        _first_load_seen.clear()


class TestSecurityAndPerfHttp(BaseTestHttp):
    def setUp(self):
        super().setUp([User, Event, ReviewSegment])

    def test_logout_sanitizes_ingress_path_and_revokes_token(self):
        User.insert(
            username="alice",
            role="viewer",
            password_hash="x$1$y$z",
            notification_tokens=[],
        ).execute()
        self.minimal_config["auth"] = {"enabled": True}
        app = self.create_app()
        with AuthTestClient(app) as client:
            # GET /logout must be rejected (404/405) to prevent CSRF logout
            self.assertIn(client.get("/logout").status_code, (404, 405))

            resp = client.post(
                "/logout",
                headers={"x-ingress-path": "//evil.example"},
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"success": True, "redirect": "/login"})

            resp_ok = client.post(
                "/logout",
                headers={"x-ingress-path": "/hass/ingress/frigate/"},
            )
            self.assertEqual(resp_ok.status_code, 200)
            self.assertEqual(
                resp_ok.json(),
                {"success": True, "redirect": "/hass/ingress/frigate/login"},
            )

            # GET /logout must not revoke token; POST /logout must revoke it on /auth
            from fastapi.testclient import TestClient

            from frigate.api.auth import create_encoded_jwt

            token = create_encoded_jwt(
                "alice", "viewer", int(time.time()) + 20 * 86400, app.jwt_token
            )
            with TestClient(app) as raw_client:
                self.assertEqual(
                    raw_client.get(
                        "/auth", cookies={"frigate_token": token}
                    ).status_code,
                    202,
                )
                raw_client.cookies.clear()
                self.assertIn(
                    raw_client.get(
                        "/logout", cookies={"frigate_token": token}
                    ).status_code,
                    (401, 404, 405),
                )
                raw_client.cookies.clear()
                self.assertEqual(
                    raw_client.get(
                        "/auth", cookies={"frigate_token": token}
                    ).status_code,
                    202,
                )
                raw_client.cookies.clear()
                logout_res = raw_client.post(
                    "/logout", cookies={"frigate_token": token}
                )
                self.assertEqual(logout_res.status_code, 200)
                self.assertIn("frigate_token", logout_res.headers.get("set-cookie", ""))
                raw_client.cookies.clear()
                self.assertEqual(
                    raw_client.get(
                        "/auth", cookies={"frigate_token": token}
                    ).status_code,
                    401,
                )

    def test_auth_malformed_server_port_does_not_500(self):
        self.minimal_config["auth"] = {"enabled": True}
        with AuthTestClient(self.create_app()) as client:
            resp = client.get("/auth", headers={"x-server-port": "not-a-port"})
            self.assertEqual(resp.status_code, 401)

    def test_notification_register_fail_closed_and_dedup_cap(self):
        User.insert(
            username="admin",
            role="admin",
            password_hash="x$1$y$z",
            notification_tokens=[],
        ).execute()
        User.insert(
            username="alice",
            role="viewer",
            password_hash="x$1$y$z",
            notification_tokens=[],
        ).execute()
        self.minimal_config["auth"] = {"enabled": True}
        with AuthTestClient(self.create_app()) as client:
            sub = {
                "endpoint": "https://fcm.googleapis.com/fcm/send/tok0",
                "keys": {"p256dh": "k", "auth": "a"},
            }
            resp = client.post(
                "/notifications/register",
                json={"sub": sub},
                headers={"remote-user": "anonymous", "remote-role": "admin"},
            )
            self.assertEqual(resp.status_code, 401)

            for i in range(MAX_NOTIFICATION_TOKENS_PER_USER + 5):
                token_sub = {
                    "endpoint": f"https://fcm.googleapis.com/fcm/send/tok{i}",
                    "keys": {"p256dh": "k", "auth": "a"},
                }
                r = client.post(
                    "/notifications/register",
                    json={"sub": token_sub},
                    headers={"remote-user": "alice", "remote-role": "viewer"},
                )
                self.assertEqual(r.status_code, 200)

            # Duplicate endpoint should not grow the list
            dup_r = client.post(
                "/notifications/register",
                json={
                    "sub": {
                        "endpoint": f"https://fcm.googleapis.com/fcm/send/tok{MAX_NOTIFICATION_TOKENS_PER_USER + 4}",
                        "keys": {"p256dh": "k2", "auth": "a2"},
                    }
                },
                headers={"remote-user": "alice", "remote-role": "viewer"},
            )
            self.assertEqual(dup_r.status_code, 200)

            alice = User.get(User.username == "alice")
            self.assertEqual(
                len(alice.notification_tokens), MAX_NOTIFICATION_TOKENS_PER_USER
            )
            self.assertEqual(alice.notification_tokens[-1]["keys"]["p256dh"], "k2")

    def test_delete_classification_model_rejects_reserved_dirs(self):
        tmpdir = tempfile.mkdtemp()
        try:
            clips = os.path.join(tmpdir, "clips")
            cache = os.path.join(tmpdir, "model_cache")
            os.makedirs(os.path.join(clips, "faces"))
            os.makedirs(cache)
            with (
                patch("frigate.api.classification.CLIPS_DIR", clips),
                patch("frigate.api.classification.MODEL_CACHE_DIR", cache),
                AuthTestClient(self.create_app()) as client,
            ):
                for reserved in ("faces", "thumbs", "export", "previews"):
                    resp = client.delete(f"/classification/{reserved}")
                    self.assertEqual(resp.status_code, 400)
                self.assertTrue(os.path.isdir(os.path.join(clips, "faces")))
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_clip_padding_and_duration_bounds(self):
        with AuthTestClient(self.create_app()) as client:
            r_neg = client.get("/events/evt1/clip.mp4?padding=-1")
            self.assertEqual(r_neg.status_code, 422)

            r_big = client.get(
                f"/events/evt1/clip.mp4?padding={MAX_CLIP_PADDING_SECONDS + 1}"
            )
            self.assertEqual(r_big.status_code, 422)

            r_rev = client.get(
                f"/review/rev1/clip.mp4?padding={MAX_CLIP_PADDING_SECONDS + 1}"
            )
            self.assertEqual(r_rev.status_code, 422)

            r_inv = client.get("/front_door/start/200/end/100/clip.mp4")
            self.assertEqual(r_inv.status_code, 400)

            r_long = client.get(
                f"/front_door/start/0/end/{MAX_CLIP_DURATION_SECONDS + 10}/clip.mp4"
            )
            self.assertEqual(r_long.status_code, 400)


if __name__ == "__main__":
    unittest.main()
