"""Pure-Python TLS scanner with PQC hybrid group detection (X25519MLKEM768)."""

from __future__ import annotations

import os
import socket
import ssl
import struct
from dataclasses import dataclass

from cryptography import x509

from qguard.models import AssetType, ContextType, RawFinding
from qguard.scanners.certs import _describe_public_key

# IANA / Draft TLS NamedGroup IDs
GROUP_X25519_MLKEM768 = 0x11EC
GROUP_X25519_KYBER768_DRAFT00 = 0x6399
GROUP_X25519 = 0x001D
GROUP_SECP256R1 = 0x0017
GROUP_SECP384R1 = 0x0018

GROUP_NAMES: dict[int, str] = {
    GROUP_X25519_MLKEM768: "X25519MLKEM768",
    GROUP_X25519_KYBER768_DRAFT00: "X25519Kyber768Draft00",
    GROUP_X25519: "X25519",
    GROUP_SECP256R1: "secp256r1",
    GROUP_SECP384R1: "secp384r1",
}

PQC_GROUPS = {GROUP_X25519_MLKEM768, GROUP_X25519_KYBER768_DRAFT00}

# TLS 1.3 HelloRetryRequest magic random value (RFC 8446 Section 4.1.3)
HRR_MAGIC = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


@dataclass
class TLSProbeResult:
    """Parsed result from a TLS ClientHello probe."""

    tls_version: str
    negotiated_group: int | None
    is_hello_retry: bool


def _ext(ext_type: int, payload: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(payload)) + payload


def build_pqc_client_hello(host: str) -> bytes:
    """Build a TLS 1.3 ClientHello advertising X25519MLKEM768 and X25519Kyber768Draft00."""
    legacy_version = b"\x03\x03"
    client_random = os.urandom(32)
    session_id = b"\x20" + os.urandom(32)

    cipher_suites = struct.pack(
        "!HHHH",
        6,
        0x1301,  # TLS_AES_128_GCM_SHA256
        0x1302,  # TLS_AES_256_GCM_SHA384
        0x1303,  # TLS_CHACHA20_POLY1305_SHA256
    )
    compression_methods = b"\x01\x00"

    # server_name (SNI)
    host_bytes = host.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
    sni_ext = _ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)

    # supported_groups: advertise PQC hybrids first, then classical fallback
    groups = [
        GROUP_X25519_MLKEM768,
        GROUP_X25519_KYBER768_DRAFT00,
        GROUP_X25519,
        GROUP_SECP256R1,
        GROUP_SECP384R1,
    ]
    groups_bytes = b"".join(struct.pack("!H", g) for g in groups)
    groups_ext = _ext(0x000A, struct.pack("!H", len(groups_bytes)) + groups_bytes)

    # signature_algorithms
    sig_algs = [0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501]
    sig_bytes = b"".join(struct.pack("!H", s) for s in sig_algs)
    sig_ext = _ext(0x000D, struct.pack("!H", len(sig_bytes)) + sig_bytes)

    # supported_versions: TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    versions_ext = _ext(0x002B, b"\x04\x03\x04\x03\x03")

    # key_share: send an X25519 key share (32 bytes); servers preferring ML-KEM will reply with HRR
    # selecting 0x11ec / 0x6399, which directly proves PQC hybrid support.
    x25519_share = os.urandom(32)
    share_entry = struct.pack("!HH", GROUP_X25519, len(x25519_share)) + x25519_share
    key_share_ext = _ext(0x0033, struct.pack("!H", len(share_entry)) + share_entry)

    extensions = sni_ext + groups_ext + sig_ext + versions_ext + key_share_ext
    body = (
        legacy_version
        + client_random
        + session_id
        + cipher_suites
        + compression_methods
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def parse_server_hello(record: bytes) -> TLSProbeResult:
    """Parse a TLS ServerHello record to extract negotiated version and key_share group."""
    if len(record) < 5 or record[0] != 0x16:
        raise ValueError("Not a TLS handshake record")

    hs_payload = record[5:]
    if len(hs_payload) < 4 or hs_payload[0] != 0x02:
        raise ValueError("Expected ServerHello handshake message")

    offset = 4  # skip type (1) + length (3)
    legacy_ver = struct.unpack("!H", hs_payload[offset : offset + 2])[0]
    offset += 2
    server_random = hs_payload[offset : offset + 32]
    offset += 32
    is_hrr = server_random == HRR_MAGIC

    sess_id_len = hs_payload[offset]
    offset += 1 + sess_id_len
    offset += 2  # cipher suite
    offset += 1  # compression method

    tls_version = "TLS 1.2" if legacy_ver == 0x0303 else f"0x{legacy_ver:04x}"
    negotiated_group: int | None = None

    if offset + 2 <= len(hs_payload):
        ext_total_len = struct.unpack("!H", hs_payload[offset : offset + 2])[0]
        offset += 2
        ext_end = min(len(hs_payload), offset + ext_total_len)
        while offset + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", hs_payload[offset : offset + 4])
            offset += 4
            ext_data = hs_payload[offset : offset + ext_len]
            offset += ext_len

            if ext_type == 0x002B and len(ext_data) >= 2:
                ver = struct.unpack("!H", ext_data[:2])[0]
                tls_version = "TLS 1.3" if ver == 0x0304 else f"0x{ver:04x}"
            elif ext_type == 0x0033 and len(ext_data) >= 2:
                negotiated_group = struct.unpack("!H", ext_data[:2])[0]

    return TLSProbeResult(
        tls_version=tls_version,
        negotiated_group=negotiated_group,
        is_hello_retry=is_hrr,
    )


def _recv_tls_record(sock: socket.socket) -> bytes:
    header = b""
    while len(header) < 5:
        chunk = sock.recv(5 - len(header))
        if not chunk:
            raise EOFError("Connection closed before TLS record header")
        header += chunk
    length = struct.unpack("!H", header[3:5])[0]
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            raise EOFError("Connection closed during TLS record payload")
        payload += chunk
    return header + payload


def probe_tls_pqc(host: str, port: int = 443, timeout: float = 5.0) -> TLSProbeResult:
    """Connect to host:port and probe PQC hybrid group negotiation."""
    hello = build_pqc_client_hello(host)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(hello)
        record = _recv_tls_record(sock)
    return parse_server_hello(record)


def _fetch_leaf_certificate(host: str, port: int = 443, timeout: float = 5.0) -> x509.Certificate | None:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if der:
                    return x509.load_der_x509_certificate(der)
    except Exception:
        return None
    return None


def scan_tls_endpoint(host: str, port: int = 443, timeout: float = 5.0) -> list[RawFinding]:
    """Scan an external TLS endpoint for PQC hybrid key exchange and leaf certificate algorithm."""
    target = f"{host}:{port}"
    findings: list[RawFinding] = []

    probe = probe_tls_pqc(host, port=port, timeout=timeout)
    group_id = probe.negotiated_group
    group_name = GROUP_NAMES.get(group_id, f"0x{group_id:04x}") if group_id is not None else "unknown"
    pqc_supported = group_id in PQC_GROUPS if group_id is not None else False

    findings.append(
        RawFinding(
            scanner="tls_scanner",
            asset_type=AssetType.PROTOCOL,
            algorithm=group_name,
            location=target,
            context=ContextType.NETWORK,
            summary=(
                f"{probe.tls_version} negotiated key exchange group {group_name} "
                f"(PQC hybrid: {'yes' if pqc_supported else 'no'})"
            ),
            metadata={
                "tls_version": probe.tls_version,
                "negotiated_group_id": f"0x{group_id:04x}" if group_id is not None else None,
                "pqc_hybrid_supported": pqc_supported,
                "hello_retry_request": probe.is_hello_retry,
            },
        )
    )

    cert = _fetch_leaf_certificate(host, port=port, timeout=timeout)
    if cert is not None:
        algo, key_size = _describe_public_key(cert.public_key())
        findings.append(
            RawFinding(
                scanner="tls_scanner",
                asset_type=AssetType.CERTIFICATE,
                algorithm=algo,
                key_size=key_size,
                location=target,
                context=ContextType.NETWORK,
                summary=f"Server leaf certificate uses {algo} ({key_size or '?'} bits)",
                metadata={
                    "subject": cert.subject.rfc4514_string(),
                    "not_after": cert.not_valid_after_utc.isoformat(),
                },
            )
        )

    return findings
