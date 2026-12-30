"""Notification apis."""

import logging
import os
from typing import Any

from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from py_vapid import Vapid01, utils

from frigate.api.auth import allow_any_authenticated
from frigate.api.defs.tags import Tags
from frigate.comms.webpush import validate_push_endpoint
from frigate.const import CONFIG_DIR
from frigate.models import User

logger = logging.getLogger(__name__)

router = APIRouter(tags=[Tags.notifications])


MAX_SUB_KEY_LENGTH = 512


def _sanitize_subscription(sub: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Validate and return a minimal subscription dict, or (None, reason)."""
    if not isinstance(sub, dict):
        return None, "subscription must be an object"

    endpoint = sub.get("endpoint")
    reason = validate_push_endpoint(endpoint)

    if reason:
        return None, reason

    keys = sub.get("keys")

    if not isinstance(keys, dict):
        return None, "subscription must include keys"

    clean_keys: dict[str, str] = {}
    # WebPusher raises on a missing key, which would break every send for the
    # user rather than just this registration
    for name in ("p256dh", "auth"):
        value = keys.get(name)

        if not isinstance(value, str) or not value:
            return None, f"subscription keys must include {name}"
        if len(value) > MAX_SUB_KEY_LENGTH:
            return None, f"subscription key {name} is too long"
        clean_keys[name] = value

    return {"endpoint": endpoint, "keys": clean_keys}, None


def _validate_subscription(sub: Any) -> str | None:
    """Return a reason the subscription is unusable, or None when it is valid."""
    _, reason = _sanitize_subscription(sub)
    return reason


@router.get(
    "/notifications/pubkey",
    dependencies=[Depends(allow_any_authenticated())],
    summary="Get VAPID public key",
    description="""Gets the VAPID public key for the notifications.
    Returns the public key or an error if notifications are not enabled.
    """,
)
def get_vapid_pub_key(request: Request):
    config = request.app.frigate_config
    notifications_enabled = config.notifications.enabled
    camera_notifications_enabled = [
        c for c in config.cameras.values() if c.enabled and c.notifications.enabled
    ]
    if not (notifications_enabled or camera_notifications_enabled):
        return JSONResponse(
            content=({"success": False, "message": "Notifications are not enabled."}),
            status_code=400,
        )

    key = Vapid01.from_file(os.path.join(CONFIG_DIR, "notifications.pem"))
    raw_pub = key.public_key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return JSONResponse(content=utils.b64urlencode(raw_pub), status_code=200)


MAX_NOTIFICATION_TOKENS_PER_USER = 50


@router.post(
    "/notifications/register",
    dependencies=[Depends(allow_any_authenticated())],
    summary="Register notifications",
    description="""Registers a notifications subscription.
    Returns a success message or an error if the subscription is not provided.
    """,
)
def register_notifications(request: Request, body: dict = None):
    if request.app.frigate_config.auth.enabled:
        username = request.headers.get("remote-user")
        if not username or username == "anonymous":
            return JSONResponse(
                content={"success": False, "message": "Authentication required."},
                status_code=401,
            )
    else:
        remote_role = request.headers.get("remote-role")
        remote_user = request.headers.get("remote-user")
        if remote_role and remote_role != "admin":
            proxy_user = (
                User.get_or_none(User.username == remote_user) if remote_user else None
            )
            if proxy_user is None or proxy_user.role != remote_role:
                return JSONResponse(
                    content={
                        "success": False,
                        "message": "Notification registration is not allowed for this proxy role.",
                    },
                    status_code=403,
                )
            username = proxy_user.username
        else:
            username = "admin"

    json: dict[str, Any] = body or {}
    sub = json.get("sub")

    if not sub:
        return JSONResponse(
            content={"success": False, "message": "Subscription must be provided."},
            status_code=400,
        )

    clean_sub, reason = _sanitize_subscription(sub)

    if reason or clean_sub is None:
        logger.warning(
            "Rejected notification registration for %s: %s", username, reason
        )
        return JSONResponse(
            content={"success": False, "message": f"Invalid subscription: {reason}"},
            status_code=400,
        )

    user = User.get_or_none(User.username == username)
    if user is None:
        logger.warning(
            "Rejected notification registration for unknown user %s", username
        )
        return JSONResponse(
            content=({"success": False, "message": "Could not find user."}),
            status_code=404,
        )

    endpoint = clean_sub["endpoint"]
    existing_tokens = user.notification_tokens or []
    tokens = [
        token
        for token in existing_tokens
        if not (isinstance(token, dict) and token.get("endpoint") == endpoint)
    ]
    tokens.append(clean_sub)
    if len(tokens) > MAX_NOTIFICATION_TOKENS_PER_USER:
        tokens = tokens[-MAX_NOTIFICATION_TOKENS_PER_USER:]

    User.update(notification_tokens=tokens).where(User.username == username).execute()

    return JSONResponse(
        content=({"success": True, "message": "Successfully saved token."}),
        status_code=200,
    )
