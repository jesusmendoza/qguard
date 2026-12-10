"""Tests for pure-Python TLS ClientHello builder and ServerHello parser."""

import os
import struct

from qguard.scanners.tls import (
    GROUP_X25519_MLKEM768,
    HRR_MAGIC,
    build_pqc_client_hello,
    parse_server_hello,
)


def test_client_hello_contains_pqc_groups_and_sni() -> None:
    packet = build_pqc_client_hello("example.com")
    assert packet[0] == 0x16  # TLS handshake record
    assert b"example.com" in packet
    assert struct.pack("!H", GROUP_X25519_MLKEM768) in packet


def test_parse_server_hello_hrr_with_mlkem768() -> None:
    # Construct a minimal TLS 1.3 HelloRetryRequest selecting X25519MLKEM768
    ext_supported_versions = struct.pack("!HHH", 0x002B, 2, 0x0304)
    ext_key_share = struct.pack("!HHH", 0x0033, 2, GROUP_X25519_MLKEM768)
    extensions = ext_supported_versions + ext_key_share

    body = (
        b"\x03\x03"
        + HRR_MAGIC
        + b"\x00"  # empty session id
        + b"\x13\x01"  # TLS_AES_128_GCM_SHA256
        + b"\x00"  # compression null
        + struct.pack("!H", len(extensions))
        + extensions
    )
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs

    parsed = parse_server_hello(record)
    assert parsed.tls_version == "TLS 1.3"
    assert parsed.is_hello_retry is True
    assert parsed.negotiated_group == GROUP_X25519_MLKEM768


def test_parse_server_hello_standard_x25519() -> None:
    ext_supported_versions = struct.pack("!HHH", 0x002B, 2, 0x0304)
    key_bytes = os.urandom(32)
    ext_key_share = struct.pack("!HHHH", 0x0033, 4 + 32, 0x001D, 32) + key_bytes
    extensions = ext_supported_versions + ext_key_share

    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x00"
        + b"\x13\x01"
        + b"\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs

    parsed = parse_server_hello(record)
    assert parsed.tls_version == "TLS 1.3"
    assert parsed.is_hello_retry is False
    assert parsed.negotiated_group == 0x001D
