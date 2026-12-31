"""Same-origin check for browser WebSocket handshakes and go2rtc stream requests."""

from urllib.parse import urlsplit


def _parse_origin(value: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


def _parse_host_header(value: str) -> tuple[str, int | None] | None:
    try:
        parsed = urlsplit(f"//{value}")
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return None
    if not host:
        return None
    return host, port


def origin_allowed(
    origin: str | None,
    host: str | None,
    forwarded_host: str | None,
    scheme: str | None = None,
) -> bool:
    """Return True unless a browser sent the request from a foreign origin.

    Browsers always send Origin on a WebSocket handshake, so a missing Origin
    means a non-browser client. A page cannot add headers to a handshake, so
    X-Forwarded-Host comes from a proxy. When a matching Host or
    X-Forwarded-Host header includes an explicit port, Origin's effective port
    must match one of those explicit ports. When ``scheme`` (e.g. from
    X-Forwarded-Proto) is ``https``, a non-HTTPS Origin is rejected as a
    downgrade; an ``https`` Origin is still accepted when ``scheme`` is
    ``http`` because Frigate's nginx overwrites X-Forwarded-Proto with its own
    scheme behind TLS-terminating reverse proxies and Home Assistant Ingress.
    """
    if origin is None:
        return True

    parsed_origin = _parse_origin(origin)
    if parsed_origin is None:
        return False

    origin_scheme, origin_host, origin_port = parsed_origin
    expected_scheme = (scheme or "").split(",")[0].strip().lower()
    if expected_scheme == "https" and origin_scheme != "https":
        return False

    raw_hosts = ((forwarded_host or "").split(",")[0].strip(), (host or "").strip())

    matched_host = False
    explicit_ports: set[int] = set()
    for raw in raw_hosts:
        if not raw:
            continue
        parsed = _parse_host_header(raw)
        if parsed is None:
            continue
        cand_host, cand_port = parsed
        if cand_host == origin_host:
            matched_host = True
            if cand_port is not None:
                explicit_ports.add(cand_port)

    if not matched_host:
        return False
    if explicit_ports and origin_port not in explicit_ports:
        return False
    return True
