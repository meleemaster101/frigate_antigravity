"""Facilitates communication between processes."""

import hashlib
import hmac
import logging
import multiprocessing as mp
import os
import pickle
import secrets
import threading
from multiprocessing.synchronize import Event as MpEvent
from typing import Any

import zmq

logger = logging.getLogger(__name__)

SOCKET_PUB_SUB = "ipc:///tmp/cache/config"
_ROOT_SOCKET_DIR = "/run/frigate"
_ROOT_SOCKET_PUB_SUB = f"ipc://{_ROOT_SOCKET_DIR}/config"
_HMAC_ENV_VAR = "FRIGATE_IPC_HMAC_KEY"
_HMAC_TAG_LEN = 32


def _get_ipc_hmac_key() -> bytes:
    """Return the per-process-tree HMAC key inherited by Frigate worker processes."""
    raw = os.environ.get(_HMAC_ENV_VAR)
    if not raw:
        raw = secrets.token_hex(32)
        os.environ[_HMAC_ENV_VAR] = raw
    return raw.encode("ascii")


# Ensure the key is generated in the parent process before workers are spawned.
_get_ipc_hmac_key()


def _resolve_socket_path() -> str:
    """Keep patched SOCKET_PUB_SUB for tests; isolate root sockets under /run/frigate."""
    if SOCKET_PUB_SUB != "ipc:///tmp/cache/config":
        return SOCKET_PUB_SUB
    if os.geteuid() == 0:
        try:
            os.makedirs(_ROOT_SOCKET_DIR, mode=0o700, exist_ok=True)
            os.chmod(_ROOT_SOCKET_DIR, 0o700)
            return _ROOT_SOCKET_PUB_SUB
        except OSError:
            pass
    return SOCKET_PUB_SUB


class ConfigPublisher:
    """Publishes config changes to different processes."""

    def __init__(self) -> None:
        self.context = zmq.Context()
        self.socket = self.context.socket(zmq.PUB)
        self._hmac_key = _get_ipc_hmac_key()
        self.socket.bind(_resolve_socket_path())
        self.stop_event: MpEvent = mp.Event()
        self.lock = threading.Lock()

    def publish(self, topic: str, payload: Any) -> None:
        """There is no communication back to the processes."""
        data = pickle.dumps(payload, protocol=pickle.HIGHEST_PROTOCOL)
        tag = hmac.new(
            self._hmac_key, topic.encode("utf-8") + b"\x00" + data, hashlib.sha256
        ).digest()
        with self.lock:
            self.socket.send_string(topic, flags=zmq.SNDMORE)
            self.socket.send(tag + data)

    def stop(self) -> None:
        self.stop_event.set()
        self.socket.close(linger=0)
        self.context.destroy(linger=0)


class ConfigSubscriber:
    """Simplifies receiving an updated config."""

    def __init__(self, topic: str, exact: bool = False) -> None:
        self.topic = topic
        self.exact = exact
        self.context = zmq.Context()
        self.socket = self.context.socket(zmq.SUB)
        self._hmac_key = _get_ipc_hmac_key()
        self.socket.setsockopt_string(zmq.SUBSCRIBE, topic)
        self.socket.connect(_resolve_socket_path())

    def check_for_update(self) -> tuple[str, Any] | tuple[None, None]:
        """Returns updated config or None if no update."""
        try:
            topic = self.socket.recv_string(flags=zmq.NOBLOCK)
            signed = self.socket.recv()

            if len(signed) <= _HMAC_TAG_LEN:
                logger.warning("Dropped truncated IPC config frame on topic %s", topic)
                return (None, None)

            tag = signed[:_HMAC_TAG_LEN]
            data = signed[_HMAC_TAG_LEN:]
            expected = hmac.new(
                self._hmac_key, topic.encode("utf-8") + b"\x00" + data, hashlib.sha256
            ).digest()
            if not hmac.compare_digest(tag, expected):
                logger.warning(
                    "Dropped unauthenticated IPC config frame on topic %s", topic
                )
                return (None, None)

            obj = pickle.loads(data)

            if not self.exact or self.topic == topic:
                return (topic, obj)
            else:
                return (None, None)
        except (zmq.ZMQError, UnicodeDecodeError, pickle.UnpicklingError, ValueError):
            return (None, None)

    def stop(self) -> None:
        self.socket.close(linger=0)
        self.context.destroy(linger=0)
