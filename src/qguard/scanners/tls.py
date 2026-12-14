"""Pure-Python TLS scanner with PQC hybrid group detection (X25519MLKEM768)."""

from __future__ import annotations

import ipaddress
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

# Bounds for untrusted records and error text exposed by the scanner.
MAX_TLS_RECORD_PAYLOAD = 18_432  # 2^14 + 2048 (max TLS 1.2 ciphertext expansion allowance)
MAX_HOST_DISPLAY = 120

# TLS Alert levels / descriptions (RFC 5246, RFC 8446, IANA TLS Alert Registry)
ALERT_LEVEL_WARNING = 1
ALERT_LEVEL_FATAL = 2
ALERT_LEVEL_NAMES: dict[int, str] = {ALERT_LEVEL_WARNING: "warning", ALERT_LEVEL_FATAL: "fatal"}
ALERT_DESCRIPTIONS: dict[int, str] = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    21: "decryption_failed",
    22: "record_overflow",
    30: "decompression_failure",
    40: "handshake_failure",
    41: "no_certificate",
    42: "bad_certificate",
    43: "unsupported_certificate",
    44: "certificate_revoked",
    45: "certificate_expired",
    46: "certificate_unknown",
    47: "illegal_parameter",
    48: "unknown_ca",
    49: "access_denied",
    50: "decode_error",
    51: "decrypt_error",
    60: "export_restriction",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    90: "user_canceled",
    100: "no_renegotiation",
    109: "missing_extension",
    110: "unsupported_extension",
    111: "certificate_unobtainable",
    112: "unrecognized_name",
    113: "bad_certificate_status_response",
    114: "bad_certificate_hash_value",
    115: "unknown_psk_identity",
    116: "certificate_required",
    120: "no_application_protocol",
}
_BENIGN_ALERT_DESCRIPTIONS = frozenset({0, 90, 100})

# Small, deliberate set of TLS 1.2 legacy/weak cipher suites offered by the weak-cipher probe.
WEAK_CIPHER_SUITES: dict[int, str] = {
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
}

# Names for common modern suites, so selected cipher suites are reported clearly.
COMMON_CIPHER_SUITES: dict[int, str] = {
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
}


class _TLSProbeError(ValueError):
    """Private, bounded parse/connection error (never carries raw exception text)."""


@dataclass(frozen=True)
class TLSAlert:
    """Parsed TLS Alert record (content type 0x15)."""

    level: int
    description: int
    level_name: str
    description_name: str

    @property
    def is_fatal(self) -> bool:
        return self.level == ALERT_LEVEL_FATAL

    @property
    def is_meaningful(self) -> bool:
        """Fatal alerts and non-benign warnings deserve an explicit finding."""
        return self.is_fatal or self.description not in _BENIGN_ALERT_DESCRIPTIONS


@dataclass
class TLSProbeResult:
    """Parsed result from a TLS ClientHello probe."""

    tls_version: str
    negotiated_group: int | None
    is_hello_retry: bool
    selected_cipher_suite: int | None = None
    alert: TLSAlert | None = None
    effective_host: str | None = None
    used_www_fallback: bool = False
    www_fallback_reason: str | None = None


@dataclass(frozen=True)
class TLS12ProbeResult:
    """Result of the bounded TLS 1.2 legacy cipher suite probe."""

    tls_version: str
    selected_cipher_suite: int | None
    selected_cipher_suite_name: str
    weak_cipher_suite: bool
    weak_primitives: tuple[str, ...]
    alert: TLSAlert | None = None


def _bounded(text: str, limit: int = MAX_HOST_DISPLAY) -> str:
    return text[:limit]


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


def parse_tls_alert(record: bytes) -> TLSAlert | None:
    """Parse a TLS Alert record (content type 0x15) safely; return None for other records."""
    if len(record) < 5 or record[0] != 0x15:
        return None
    payload = record[5:7]
    level = payload[0] if payload else 0
    description = payload[1] if len(payload) > 1 else 0
    return TLSAlert(
        level=level,
        description=description,
        level_name=ALERT_LEVEL_NAMES.get(level, f"unknown_{level}"),
        description_name=ALERT_DESCRIPTIONS.get(description, f"unknown_{description}"),
    )


def parse_server_hello(record: bytes) -> TLSProbeResult:
    """Parse a TLS ServerHello record to extract negotiated version, cipher and key_share group.

    TLS Alert records (content type 0x15) are returned as an explicit alert result
    instead of raising a generic parse error.
    """
    if len(record) < 5:
        raise _TLSProbeError("Truncated TLS record")
    if record[0] == 0x15:
        return TLSProbeResult(
            tls_version="TLS alert",
            negotiated_group=None,
            is_hello_retry=False,
            alert=parse_tls_alert(record),
        )
    if record[0] != 0x16:
        raise _TLSProbeError("Not a TLS handshake record")

    hs_payload = record[5:]
    if len(hs_payload) < 4 or hs_payload[0] != 0x02:
        raise _TLSProbeError("Expected ServerHello handshake message")

    offset = 4  # skip type (1) + length (3)
    if offset + 35 > len(hs_payload):
        raise _TLSProbeError("Truncated ServerHello")
    legacy_ver = struct.unpack("!H", hs_payload[offset : offset + 2])[0]
    offset += 2
    server_random = hs_payload[offset : offset + 32]
    offset += 32
    is_hrr = server_random == HRR_MAGIC

    sess_id_len = hs_payload[offset]
    offset += 1
    if offset + sess_id_len + 3 > len(hs_payload):
        raise _TLSProbeError("Truncated ServerHello")
    offset += sess_id_len
    selected_cipher_suite = struct.unpack("!H", hs_payload[offset : offset + 2])[0]
    offset += 2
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
            ext_data = hs_payload[offset : min(offset + ext_len, ext_end)]
            offset += ext_len

            if ext_type == 0x002B and len(ext_data) >= 2:
                ver = struct.unpack("!H", ext_data[:2])[0]
                tls_version = "TLS 1.3" if ver == 0x0304 else f"0x{ver:04x}"
            elif ext_type == 0x0033 and len(ext_data) >= 2:
                negotiated_group = struct.unpack("!H", ext_data[:2])[0]
            if offset > ext_end:
                break

    return TLSProbeResult(
        tls_version=tls_version,
        negotiated_group=negotiated_group,
        is_hello_retry=is_hrr,
        selected_cipher_suite=selected_cipher_suite,
    )


def _recv_tls_record(sock: socket.socket) -> bytes:
    header = b""
    while len(header) < 5:
        chunk = sock.recv(5 - len(header))
        if not chunk:
            raise EOFError("Connection closed before TLS record header")
        header += chunk
    length = struct.unpack("!H", header[3:5])[0]
    if length > MAX_TLS_RECORD_PAYLOAD:
        raise _TLSProbeError("Oversized TLS record")
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            raise EOFError("Connection closed during TLS record payload")
        payload += chunk
    return header + payload


def _probe_tls_pqc_once(host: str, port: int, timeout: float) -> TLSProbeResult:
    hello = build_pqc_client_hello(host)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(hello)
        record = _recv_tls_record(sock)
    return parse_server_hello(record)


def _failure_category(exc: Exception) -> str:
    """Map private exceptions to bounded, non-sensitive reason codes."""
    if isinstance(exc, EOFError):
        return "connection_closed"
    if isinstance(exc, OSError):
        return "connection_error"
    return "parse_error"


def _try_probe(host: str, port: int, timeout: float) -> tuple[TLSProbeResult | None, str | None]:
    try:
        return _probe_tls_pqc_once(host, port, timeout), None
    except (OSError, EOFError, ValueError) as exc:
        return None, _failure_category(exc)


def _www_fallback_host(host: str) -> str | None:
    if not host or host.lower().startswith("www."):
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "www." + host
    return None


def _is_usable_probe(result: TLSProbeResult | None) -> bool:
    return result is not None and (result.alert is None or not result.alert.is_meaningful)


def probe_tls_pqc(host: str, port: int = 443, timeout: float = 5.0) -> TLSProbeResult:
    """Connect to host:port and probe PQC hybrid group negotiation.

    Retries with www.<host> when the bare hostname fails (OSError, EOFError, parse errors
    or a meaningful TLS Alert). The successful host is recorded as ``effective_host``.
    """
    result, reason = _try_probe(host, port, timeout)
    if _is_usable_probe(result):
        result.effective_host = host
        return result

    reason = reason or "tls_alert"
    fallback_host = _www_fallback_host(host)
    fallback: TLSProbeResult | None = None
    if fallback_host is not None:
        fallback, _ = _try_probe(fallback_host, port, timeout)
        if _is_usable_probe(fallback):
            fallback.effective_host = fallback_host
            fallback.used_www_fallback = True
            fallback.www_fallback_reason = reason
            return fallback

    if result is None and fallback is not None and fallback.alert is not None:
        fallback.effective_host = fallback_host
        fallback.used_www_fallback = True
        fallback.www_fallback_reason = reason
        return fallback
    if result is not None:
        result.effective_host = host
        return result
    raise _TLSProbeError(f"TLS probe failed for {_bounded(host)} ({reason})")


def cipher_suite_name(suite_id: int | None) -> str:
    """Return a bounded, human-readable name for a TLS cipher suite id."""
    if suite_id is None:
        return "unknown"
    return WEAK_CIPHER_SUITES.get(suite_id) or COMMON_CIPHER_SUITES.get(suite_id) or f"0x{suite_id:04x}"


def weak_cipher_primitives(name: str) -> tuple[str, ...]:
    """List weak/legacy primitives (RC4, DES, 3DES, MD5, SHA1, NULL, EXPORT, ...) in a suite name."""
    upper = name.upper()
    weak: list[str] = []
    if "EXPORT" in upper or "40_" in upper or "_40" in upper or "DES40" in upper:
        weak.append("EXPORT")
    for token in ("3DES", "RC4", "RC2", "NULL", "MD5"):
        if token in upper:
            weak.append(token)
    if "3DES" not in upper and "DES" in upper:
        weak.append("DES")
    if "SHA" in upper and not any(k in upper for k in ("SHA256", "SHA384", "SHA-256", "SHA-384")):
        weak.append("SHA1")
    return tuple(dict.fromkeys(weak))


def build_tls12_client_hello(host: str) -> bytes:
    """Build a bounded TLS 1.2 ClientHello offering only weak/legacy cipher suites."""
    legacy_version = b"\x03\x03"
    client_random = os.urandom(32)
    session_id = b"\x00"

    suite_ids = tuple(WEAK_CIPHER_SUITES)
    cipher_suites = struct.pack("!H", 2 * len(suite_ids)) + b"".join(struct.pack("!H", s) for s in suite_ids)
    compression_methods = b"\x01\x00"

    # server_name (SNI)
    host_bytes = host.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
    sni_ext = _ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)

    # Classical groups only; no supported_versions extension keeps the offer at TLS 1.2.
    groups = [GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]
    groups_bytes = b"".join(struct.pack("!H", g) for g in groups)
    groups_ext = _ext(0x000A, struct.pack("!H", len(groups_bytes)) + groups_bytes)

    sig_algs = [0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501]
    sig_bytes = b"".join(struct.pack("!H", s) for s in sig_algs)
    sig_ext = _ext(0x000D, struct.pack("!H", len(sig_bytes)) + sig_bytes)

    extensions = sni_ext + groups_ext + sig_ext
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
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _unknown_tls12_result(alert: TLSAlert | None = None) -> TLS12ProbeResult:
    return TLS12ProbeResult(
        tls_version="unknown",
        selected_cipher_suite=None,
        selected_cipher_suite_name="unknown",
        weak_cipher_suite=False,
        weak_primitives=(),
        alert=alert,
    )


def probe_tls12_weak_ciphers(host: str, port: int = 443, timeout: float = 5.0) -> TLS12ProbeResult:
    """Bounded TLS 1.2 probe: one connection, one record, a small set of legacy cipher suites.

    Detects whether the server negotiates one of the offered weak suites by parsing the
    selected cipher suite from the ServerHello. Failures/alerts become a non-weak result.
    """
    try:
        hello = build_tls12_client_hello(host)
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(hello)
            record = _recv_tls_record(sock)
    except (OSError, EOFError, ValueError):
        return _unknown_tls12_result()

    if record[0] == 0x15:
        return _unknown_tls12_result(parse_tls_alert(record))
    try:
        parsed = parse_server_hello(record)
    except ValueError:
        return _unknown_tls12_result()

    suite_id = parsed.selected_cipher_suite
    name = cipher_suite_name(suite_id)
    primitives = weak_cipher_primitives(name)
    return TLS12ProbeResult(
        tls_version=parsed.tls_version,
        selected_cipher_suite=suite_id,
        selected_cipher_suite_name=name,
        weak_cipher_suite=suite_id in WEAK_CIPHER_SUITES or bool(primitives),
        weak_primitives=primitives,
        alert=parsed.alert,
    )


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
    """Scan an external TLS endpoint for PQC hybrid key exchange, weak ciphers and leaf cert algorithm."""
    findings: list[RawFinding] = []

    probe = probe_tls_pqc(host, port=port, timeout=timeout)
    effective_host = probe.effective_host or host
    effective_target = f"{effective_host}:{port}"
    common_metadata: dict[str, object] = {
        "requested_host": host,
        "effective_host": effective_host,
        "www_fallback": probe.used_www_fallback,
    }
    if probe.used_www_fallback:
        common_metadata["www_fallback_reason"] = probe.www_fallback_reason

    weak = probe_tls12_weak_ciphers(effective_host, port=port, timeout=timeout)

    if probe.alert is not None and probe.alert.is_meaningful:
        alert = probe.alert
        findings.append(
            RawFinding(
                scanner="tls_scanner",
                asset_type=AssetType.PROTOCOL,
                algorithm=f"TLS Alert: {alert.description_name}",
                location=effective_target,
                context=ContextType.NETWORK,
                summary=(
                    f"TLS probe received a {alert.level_name} alert: {alert.description_name} "
                    f"(description {alert.description}); no ServerHello was negotiated"
                ),
                metadata={
                    **common_metadata,
                    "tls_alert": True,
                    "alert_level": alert.level,
                    "alert_level_name": alert.level_name,
                    "alert_description": alert.description,
                    "alert_description_name": alert.description_name,
                    "tls_version": probe.tls_version,
                },
            )
        )
    else:
        group_id = probe.negotiated_group
        group_name = GROUP_NAMES.get(group_id, f"0x{group_id:04x}") if group_id is not None else "unknown"
        pqc_supported = group_id in PQC_GROUPS if group_id is not None else False

        findings.append(
            RawFinding(
                scanner="tls_scanner",
                asset_type=AssetType.PROTOCOL,
                algorithm=group_name,
                location=effective_target,
                context=ContextType.NETWORK,
                summary=(
                    f"{probe.tls_version} negotiated key exchange group {group_name} "
                    f"(PQC hybrid: {'yes' if pqc_supported else 'no'})"
                ),
                metadata={
                    **common_metadata,
                    "tls_version": probe.tls_version,
                    "negotiated_group_id": f"0x{group_id:04x}" if group_id is not None else None,
                    "pqc_hybrid_supported": pqc_supported,
                    "hello_retry_request": probe.is_hello_retry,
                    "tls12_selected_cipher_suite": weak.selected_cipher_suite_name,
                    "tls12_weak_cipher_suite": weak.weak_cipher_suite,
                },
            )
        )

    if weak.weak_cipher_suite:
        primitives = "-".join(weak.weak_primitives) or weak.selected_cipher_suite_name
        suite_id = weak.selected_cipher_suite
        suite_label = f"0x{suite_id:04x}" if suite_id is not None else "unknown"
        findings.append(
            RawFinding(
                scanner="tls_scanner",
                asset_type=AssetType.PROTOCOL,
                algorithm=primitives,
                location=effective_target,
                context=ContextType.NETWORK,
                summary=(
                    f"{weak.tls_version} endpoint negotiated weak cipher suite "
                    f"{weak.selected_cipher_suite_name} ({suite_label}); "
                    f"weak primitives: {', '.join(weak.weak_primitives) or 'legacy'}"
                ),
                metadata={
                    **common_metadata,
                    "tls12_weak_cipher_suite": True,
                    "selected_cipher_suite": weak.selected_cipher_suite_name,
                    "selected_cipher_suite_id": suite_label,
                    "weak_primitives": list(weak.weak_primitives),
                    "tls_version": weak.tls_version,
                    "offered_cipher_suites": list(WEAK_CIPHER_SUITES.values()),
                },
            )
        )

    cert = _fetch_leaf_certificate(effective_host, port=port, timeout=timeout)
    if cert is not None:
        algo, key_size = _describe_public_key(cert.public_key())
        findings.append(
            RawFinding(
                scanner="tls_scanner",
                asset_type=AssetType.CERTIFICATE,
                algorithm=algo,
                key_size=key_size,
                location=effective_target,
                context=ContextType.NETWORK,
                summary=f"Server leaf certificate uses {algo} ({key_size or '?'} bits)",
                metadata={
                    **common_metadata,
                    "subject": cert.subject.rfc4514_string(),
                    "not_after": cert.not_valid_after_utc.isoformat(),
                },
            )
        )

    return findings
