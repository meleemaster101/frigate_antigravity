"""Tests that unauthenticated internal-port access is completely removed from /auth."""

import os
from unittest.mock import MagicMock, Mock, patch

from frigate.api.fastapi_app import create_fastapi_app
from frigate.config import FrigateConfig
from frigate.config.camera.updater import CameraConfigUpdatePublisher
from frigate.const import JWT_SECRET_ENV_VAR
from frigate.models import Event, Recordings, ReviewSegment
from frigate.test.http_api.base_http_test import AuthTestClient, BaseTestHttp


@patch.dict(os.environ, {JWT_SECRET_ENV_VAR: "test-secret"})
class TestAuthInternalPortRemoved(BaseTestHttp):
    """Ensure /auth never grants anonymous admin based on x-server-port."""

    def setUp(self):
        super().setUp(models=[Event, Recordings, ReviewSegment])
        self.minimal_config = {
            "mqtt": {"host": "mqtt"},
            "auth": {"enabled": True},
            "networking": {"listen": {"external": 8971}},
            "cameras": {
                "front_door": {
                    "ffmpeg": {
                        "inputs": [
                            {"path": "rtsp://10.0.0.1:554/video", "roles": ["detect"]}
                        ]
                    },
                    "detect": {
                        "height": 1080,
                        "width": 1920,
                        "fps": 5,
                    },
                }
            },
        }

    def _create_app(self, config_override: dict | None = None):
        mock_publisher = Mock(spec=CameraConfigUpdatePublisher)
        mock_publisher.publisher = MagicMock()
        cfg = config_override if config_override is not None else self.minimal_config
        return create_fastapi_app(
            FrigateConfig(**cfg),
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

    def test_port_5000_rejected_without_credentials(self):
        app = self._create_app()
        with AuthTestClient(app) as client:
            resp = client.get("/auth", headers={"x-server-port": "5000"})

        self.assertEqual(resp.status_code, 401)
        self.assertNotIn("remote-role", resp.headers)
        self.assertNotIn("remote-user", resp.headers)

    def test_port_8971_rejected_without_credentials(self):
        app = self._create_app()
        with AuthTestClient(app) as client:
            resp = client.get("/auth", headers={"x-server-port": "8971"})

        self.assertEqual(resp.status_code, 401)
        self.assertNotIn("remote-role", resp.headers)

    def test_port_5003_rejected_without_credentials(self):
        app = self._create_app()
        with AuthTestClient(app) as client:
            resp = client.get("/auth", headers={"x-server-port": "5003"})

        self.assertEqual(resp.status_code, 401)
        self.assertNotIn("remote-role", resp.headers)

    def test_cross_origin_websocket_denied_with_port_5000(self):
        app = self._create_app()
        with AuthTestClient(app) as client:
            resp = client.get(
                "/auth",
                headers={
                    "x-server-port": "5000",
                    "x-original-url": "/ws",
                    "x-original-host": "frigate.lan:5000",
                    "origin": "https://evil.example",
                    "x-original-upgrade": "websocket",
                },
            )

        self.assertEqual(resp.status_code, 403)

    def test_cross_origin_go2rtc_stream_denied_with_port_5000(self):
        app = self._create_app()
        with AuthTestClient(app) as client:
            resp = client.get(
                "/auth",
                headers={
                    "x-server-port": "5000",
                    "x-original-url": "/live/mse/api/ws?src=front_door",
                    "x-original-host": "frigate.lan:5000",
                    "origin": "https://evil.example",
                    "x-original-upgrade": "websocket",
                    "x-go2rtc-stream-proxy": "1",
                },
            )

        self.assertEqual(resp.status_code, 403)

    def test_legacy_listen_internal_cannot_restore_bypass(self):
        legacy_config = {
            **self.minimal_config,
            "networking": {"listen": {"internal": 5000, "external": 8971}},
        }
        app = self._create_app(legacy_config)
        self.assertFalse(hasattr(app, "auth_internal_port"))
        self.assertFalse(hasattr(app.frigate_config.networking.listen, "internal"))
        with AuthTestClient(app) as client:
            resp = client.get("/auth", headers={"x-server-port": "5000"})

        self.assertEqual(resp.status_code, 401)
        self.assertNotIn("remote-role", resp.headers)
