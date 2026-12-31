"""Authorization helpers for JSMPEG websocket clients."""

from typing import Any

from frigate.config import FrigateConfig
from frigate.models import User

_role_cameras_cache: (
    tuple[
        tuple[tuple[str, tuple[str, ...]], ...],
        frozenset[str],
        dict[str, set[str]],
    ]
    | None
) = None


def _get_allowed_cameras_cached(
    role: str,
    roles_dict: dict[str, list[str]],
    all_camera_names: set[str],
) -> set[str]:
    global _role_cameras_cache
    roles_key = tuple(sorted((r, tuple(v)) for r, v in roles_dict.items()))
    cams_key = frozenset(all_camera_names)
    if (
        _role_cameras_cache is None
        or _role_cameras_cache[0] != roles_key
        or _role_cameras_cache[1] != cams_key
    ):
        _role_cameras_cache = (roles_key, cams_key, {})
    cache = _role_cameras_cache[2]
    allowed = cache.get(role)
    if allowed is None:
        allowed = set(User.get_allowed_cameras(role, roles_dict, all_camera_names))
        cache[role] = allowed
    return allowed


def _get_valid_ws_roles(ws: Any, config: FrigateConfig) -> list[str]:
    role_header = ws.environ.get("HTTP_REMOTE_ROLE", "")
    roles = [
        role.strip()
        for role in role_header.split(config.proxy.separator)
        if role.strip()
    ]
    return [role for role in roles if role in config.auth.roles]


def ws_has_camera_access(ws: Any, camera_name: str, config: FrigateConfig) -> bool:
    """Return True when a websocket client is authorized for the camera path."""
    roles = _get_valid_ws_roles(ws, config)

    if not roles:
        return False

    roles_dict = config.auth.roles

    # Birdseye is a composite stream, so only users with unrestricted access
    # should receive it.
    if camera_name == "birdseye":
        return any(role == "admin" or not roles_dict.get(role) for role in roles)

    all_camera_names = set(config.cameras.keys())

    for role in roles:
        if role == "admin" or not roles_dict.get(role):
            return True

        allowed_cameras = _get_allowed_cameras_cached(
            role, roles_dict, all_camera_names
        )
        if camera_name in allowed_cameras:
            return True

    return False
