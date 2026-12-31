"""Facilitates communication between processes."""

import logging
import multiprocessing as mp
import threading
from collections.abc import Callable
from multiprocessing.synchronize import Event as MpEvent
from typing import Any

import zmq

from frigate.comms.base_communicator import Communicator
from frigate.comms.ipc_util import resolve_ipc_socket_path

logger = logging.getLogger(__name__)

_DEFAULT_SOCKET_REP_REQ = "ipc:///tmp/cache/comms"
SOCKET_REP_REQ = _DEFAULT_SOCKET_REP_REQ
_REQ_RCVTIMEO_MS = 30000
_REQ_SNDTIMEO_MS = 5000


def _socket_path() -> str:
    return resolve_ipc_socket_path(SOCKET_REP_REQ, _DEFAULT_SOCKET_REP_REQ, "comms")


class InterProcessCommunicator(Communicator):
    def __init__(self) -> None:
        # bound eagerly so subprocesses starting before start_communicators()
        # can still connect; their requests queue in zmq until the reader runs
        self.context = zmq.Context()
        self.socket = self.context.socket(zmq.REP)
        self.socket.bind(_socket_path())
        self.stop_event: MpEvent = mp.Event()
        self.reader_thread: threading.Thread | None = None

    def publish(self, topic: str, payload: Any, retain: bool = False) -> None:
        """There is no communication back to the processes."""
        pass

    def subscribe(self, receiver: Callable) -> None:
        self._dispatcher = receiver

    def start(self) -> None:
        self.reader_thread = threading.Thread(target=self.read)
        self.reader_thread.start()

    def read(self) -> None:
        while not self.stop_event.is_set():
            while True:  # load all messages that are queued
                has_message, _, _ = zmq.select([self.socket], [], [], 1)

                if not has_message:
                    break

                try:
                    raw = self.socket.recv_json(flags=zmq.NOBLOCK)
                except zmq.Again:
                    break
                except zmq.ZMQError:
                    break
                except Exception:
                    logger.exception("Error decoding IPC JSON message")
                    try:
                        self.socket.send_json([])
                    except zmq.ZMQError:
                        break
                    continue

                response: Any = None
                try:
                    if isinstance(raw, list) and len(raw) == 2:
                        topic, value = raw
                        # REP owes a reply, so a handler error must not end the thread
                        response = self._dispatcher(topic, value)
                    else:
                        logger.warning(
                            "Received unexpected payload in ZMQ recv_json: %s",
                            type(raw),
                        )
                except Exception:
                    logger.exception("Error handling IPC message")
                    response = None

                try:
                    self.socket.send_json(response if response is not None else [])
                except zmq.ZMQError:
                    break

    def stop(self) -> None:
        self.stop_event.set()
        if self.reader_thread is not None:
            self.reader_thread.join()
        self.socket.close(linger=0)
        self.context.destroy(linger=0)


class InterProcessRequestor:
    """Simplifies sending data to InterProcessCommunicator and getting a reply."""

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
        with self.lock:
            try:
                self.socket.send_json((topic, data))
                return self.socket.recv_json()
            except zmq.ZMQError:
                self._reconnect()
                return ""

    def stop(self) -> None:
        self.socket.close(linger=0)
        self.context.destroy(linger=0)
