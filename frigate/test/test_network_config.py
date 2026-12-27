"""Tests for networking config validation."""

import unittest

from pydantic import ValidationError

from frigate.config.network import ListenConfig
from frigate.const import INTERNAL_VOD_PORT
from frigate.util.config import ipv6_listen_address, parse_listen_address


class TestListenConfig(unittest.TestCase):
    def test_default_external_port(self):
        listen = ListenConfig()

        self.assertEqual(listen.external_port, 8971)
        self.assertFalse(hasattr(listen, "internal"))

    def test_address_and_port_string_is_parsed(self):
        listen = ListenConfig(external="0.0.0.0:8971")

        self.assertEqual(listen.external_port, 8971)

    def test_legacy_internal_field_is_ignored(self):
        with self.assertLogs("frigate.config.network", level="WARNING") as logs:
            listen = ListenConfig(internal=5000, external="0.0.0.0:8971")

        self.assertEqual(listen.external_port, 8971)
        self.assertFalse(hasattr(listen, "internal"))
        self.assertTrue(any("ignored" in msg for msg in logs.output))

    def test_reserved_internal_vod_port_rejected(self):
        with self.assertRaises(ValidationError):
            ListenConfig(external=INTERNAL_VOD_PORT)

        with self.assertRaises(ValidationError):
            ListenConfig(external=f"127.0.0.1:{INTERNAL_VOD_PORT}")

    def test_valid_listen_values_are_rebuilt(self):
        cases = {
            8971: 8971,
            "8971": 8971,
            "127.0.0.1:8971": "127.0.0.1:8971",
            "0.0.0.0:8971": "0.0.0.0:8971",
            "[::1]:8971": "[::1]:8971",
            "[::]:8971": "[::]:8971",
            "[2001:DB8:0:0::1]:8971": "[2001:db8::1]:8971",
            " 8971 ": 8971,
            "8971\n": 8971,
            " 127.0.0.1:8971 ": "127.0.0.1:8971",
            "localhost:8971": "localhost:8971",
            "frigate-host.lan:8971": "frigate-host.lan:8971",
            "*:8971": "*:8971",
        }

        for value, expected in cases.items():
            with self.subTest(value=value):
                listen = ListenConfig(external=value)

                self.assertEqual(listen.external, expected)
                self.assertEqual(listen.external_port, 8971)

    def test_invalid_listen_values_rejected(self):
        cases = [
            "8971; location /x/ { alias /; autoindex on; } #:8971",
            "127.0.0.1:8971; include /etc/passwd",
            "8971 ssl",
            "8971;",
            "::1:8971",
            "[127.0.0.1]:8971",
            "[fe80::1%eth0]:8971",
            "local host:8971",
            "localhost;:8971",
            "local{host}:8971",
            "host#:8971",
            "'localhost':8971",
            '"localhost":8971',
            "-host:8971",
            "host-:8971",
            "host..lan:8971",
            "**:8971",
            "*.lan:8971",
            "unix:/tmp/sock:8971",
            "8971 8972",
            ":8971",
            "127.0.0.1:",
            "127.0.0.1:+8971",
            0,
            65536,
            -1,
        ]

        for value in cases:
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    ListenConfig(external=value)

    def test_bool_listen_value_rejected(self):
        for value in (True, False):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    ListenConfig(external=value)


class TestIPv6ListenAddress(unittest.TestCase):
    def test_wildcard_adds_ipv6_wildcard(self):
        for raw in (8971, "*:8971", "0.0.0.0:8971"):
            with self.subTest(raw=raw):
                value, port = parse_listen_address(raw)
                self.assertEqual(ipv6_listen_address(value, port), "[::]:8971")

    def test_specific_address_adds_nothing(self):
        for raw in ("127.0.0.1:8971", "localhost:8971", "[::1]:8971", "[::]:8971"):
            with self.subTest(raw=raw):
                value, port = parse_listen_address(raw)
                self.assertIsNone(ipv6_listen_address(value, port))


if __name__ == "__main__":
    unittest.main(verbosity=2)
