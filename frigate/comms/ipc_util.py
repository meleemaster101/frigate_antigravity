"""Shared helper for isolating Frigate ZMQ IPC sockets in 0o700 directories."""

import os

_ROOT_SOCKET_DIR = "/run/frigate"
_NONROOT_SOCKET_DIR = "/tmp/cache/ipc"


def resolve_ipc_socket_path(configured: str, default: str, name: str) -> str:
    """Resolve a ZMQ IPC endpoint, keeping monkeypatched test addresses verbatim."""
    if configured != default:
        return configured

    candidates = (
        (_ROOT_SOCKET_DIR, _NONROOT_SOCKET_DIR)
        if os.geteuid() == 0
        else (_NONROOT_SOCKET_DIR,)
    )
    for directory in candidates:
        try:
            os.makedirs(directory, mode=0o700, exist_ok=True)
            os.chmod(directory, 0o700)
            return f"ipc://{directory}/{name}"
        except OSError:
            continue
    return configured
