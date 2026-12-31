"""Facilitates communication between processes."""

import logging
import threading
from collections.abc import Callable
from enum import Enum
from typing import Any

import zmq

from frigate.comms.ipc_util import resolve_ipc_socket_path

logger = logging.getLogger(__name__)

_DEFAULT_SOCKET_REP_REQ = "ipc:///tmp/cache/embeddings"
SOCKET_REP_REQ = _DEFAULT_SOCKET_REP_REQ
_REQ_RCVTIMEO_MS = 30000
_REQ_SNDTIMEO_MS = 5000


def _socket_path() -> str:
    return resolve_ipc_socket_path(
        SOCKET_REP_REQ, _DEFAULT_SOCKET_REP_REQ, "embeddings"
    )


class EmbeddingsRequestEnum(Enum):
    # audio
    transcribe_audio = "transcribe_audio"
    # custom classification
    reload_classification_model = "reload_classification_model"
    # face
    clear_face_classifier = "clear_face_classifier"
    recognize_face = "recognize_face"
    register_face = "register_face"
    reprocess_face = "reprocess_face"
    # semantic search
    embed_description = "embed_description"
    embed_thumbnail = "embed_thumbnail"
    generate_search = "generate_search"
    reindex = "reindex"
    # LPR
    reprocess_plate = "reprocess_plate"
    # Review Descriptions
    summarize_review = "summarize_review"
    regenerate_review_description = "regenerate_review_description"


class EmbeddingsResponder:
    def __init__(self) -> None:
        self.context = zmq.Context()
        self.socket = self.context.socket(zmq.REP)
        self.socket.bind(_socket_path())

    def check_for_request(self, process: Callable) -> None:
        while True:  # load all messages that are queued
            has_message, _, _ = zmq.select([self.socket], [], [], 0.01)

            if not has_message:
                break

            try:
                raw = self.socket.recv_json(flags=zmq.NOBLOCK)
            except zmq.Again:
                break
            except zmq.ZMQError:
                break
            except Exception:
                logger.exception("Error decoding embeddings IPC JSON message")
                try:
                    self.socket.send_json([])
                except zmq.ZMQError:
                    break
                continue

            response: Any = None
            try:
                if isinstance(raw, list) and len(raw) == 2:
                    topic, value = raw
                    response = process(topic, value)
                else:
                    logger.warning(
                        "Received unexpected payload in embeddings ZMQ recv_json: %s",
                        type(raw),
                    )
            except Exception:
                logger.exception("Error handling embeddings IPC message")
                response = None

            try:
                self.socket.send_json(response if response is not None else [])
            except zmq.ZMQError:
                break

    def stop(self) -> None:
        self.socket.close(linger=0)
        self.context.destroy(linger=0)


class EmbeddingsRequestor:
    """Simplifies sending data to EmbeddingsResponder and getting a reply."""

    def __init__(self) -> None:
        self.context = zmq.Context()
        self.lock = threading.Lock()
        self._address = _socket_path()
        self.socket = self._create_socket()

    def _create_socket(self) -> zmq.Socket:
        sock = self.context.socket(zmq.REQ)
        sock.setsockopt(zmq.RCVTIMEO, _REQ_RCVTIMEO_MS)
        sock.setsockopt(zmq.SNDTIMEO, _REQ_SNDTIMEO_MS)
        sock.setsockopt(zmq.LINGER, 0)
        sock.connect(self._address)
        return sock

    def _reconnect(self) -> None:
        try:
            self.socket.close(linger=0)
        except zmq.ZMQError:
            pass
        self.socket = self._create_socket()

    def send_data(self, topic: str, data: Any) -> Any:
        """Sends data and then waits for reply."""
        # an overlapping call fails fast so a slow reply can't stall the API
        if not self.lock.acquire(blocking=False):
            return ""

        try:
            self.socket.send_json((topic, data))
            return self.socket.recv_json()
        except zmq.ZMQError:
            self._reconnect()
            return ""
        finally:
            self.lock.release()

    def stop(self) -> None:
        self.socket.close(linger=0)
        self.context.destroy(linger=0)
