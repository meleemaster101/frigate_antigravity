"""Prints the nginx settings as json to stdout."""

import json
import os
import sys
from typing import Any

from ruamel.yaml import YAML

sys.path.insert(0, "/opt/frigate")
from frigate.util.config import (
    find_config_file,
    ipv6_listen_address,
    parse_listen_address,
)

sys.path.remove("/opt/frigate")

yaml = YAML()

config_file = find_config_file()

try:
    with open(config_file) as f:
        raw_config = f.read()

    if config_file.endswith((".yaml", ".yml")):
        config: dict[str, Any] = yaml.load(raw_config)
    elif config_file.endswith(".json"):
        config: dict[str, Any] = json.loads(raw_config)
except FileNotFoundError:
    config: dict[str, Any] = {}

tls_config: dict[str, Any] = config.get("tls", {})
tls_config.setdefault("enabled", True)

networking_config: dict[str, Any] = config.get("networking", {})
ipv6_config: dict[str, Any] = networking_config.get("ipv6", {})
ipv6_config.setdefault("enabled", False)

listen_config: dict[str, Any] = networking_config.get("listen", {})

# Frigate's own validation runs elsewhere, and a bad value here must not stop nginx
# from serving the safe-mode UI.
if "internal" in listen_config:
    print(
        "[WARN] networking.listen.internal is ignored because the unauthenticated port 5000 endpoint has been removed",
        file=sys.stderr,
    )
    listen_config.pop("internal", None)

try:
    value, port = parse_listen_address(listen_config.get("external", 8971))
except ValueError:
    print(
        "[WARN] Invalid networking.listen.external, using 8971",
        file=sys.stderr,
    )
    value, port = 8971, 8971

listen_config["external"] = value
listen_config["external_port"] = port
listen_config["external_ipv6"] = (
    ipv6_listen_address(value, port) if ipv6_config["enabled"] else None
)

if listen_config["external_port"] == 5003:
    print(
        "[ERROR] networking.listen.external cannot use reserved internal VOD port 5003",
        file=sys.stderr,
    )
    sys.exit(1)

base_path = os.environ.get("FRIGATE_BASE_PATH", "")

result: dict[str, Any] = {
    "tls": tls_config,
    "ipv6": ipv6_config,
    "listen": listen_config,
    "base_path": base_path,
}

print(json.dumps(result))
