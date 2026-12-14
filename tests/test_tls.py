"""Tests for pure-Python TLS ClientHello builder, ServerHello parser and hardened probes."""

from __future__ import annotations

import os
import struct

import pytest

from qguard.models import QuantumThreatType, RiskLevel
from qguard.risk import evaluate_finding
from qguard.scanners import tls
from qguard.scanners.tls import (
    GROUP_X25519_MLKEM768,
    HRR_MAGIC,
    WEAK_CIPHER_SUITES,
    TLS12ProbeResult,
    TLSAlert,
    TLSProbeResult,
    build_pqc_client_hello,
    build_tls12_client_hello,
    cipher_suite_name,
    parse_server_hello,
    parse_tls_alert,
    probe_tls12_weak_ciphers,
    probe_tls_pqc,
    scan_tls_endpoint,
    weak_cipher_primitives,
)


def _server_hello_record(
    suite: int = 0x1301,
    *,
    version: int = 0x0303,
    server_random: bytes | None = None,
    extensions: bytes = b"",
) -> bytes:
    """Deterministic synthetic ServerHello record."""
    body = (
        struct.pack("!H", version)
        + (server_random if server_random is not None else bytes(32))
        + b"\x00"  # empty session id
        + struct.pack("!H", suite)
        + b"\x00"  # compression null
        + struct.pack("!H", len(extensions))
        + extensions
    )
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def _alert_record(level: int = 2, description: int = 40, extra: bytes = b"") -> bytes:
    payload = bytes([level, description]) + extra
    return b"\x15\x03\x03" + struct.pack("!H", len(payload)) + payload


def _tls13_extensions(group: int = GROUP_X25519_MLKEM768) -> bytes:
    return struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHH", 0x0033, 2, group)


class _FakeSocket:
    """Deterministic socket serving one synthetic TLS record in recv-sized chunks."""

    def __init__(self, record: bytes) -> None:
        self._record = record
        self.sent = b""
        self.timeout: float | None = None

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def sendall(self, data: bytes) -> None:
        self.sent = data

    def recv(self, size: int) -> bytes:
        chunk, self._record = self._record[:size], self._record[size:]
        return chunk

    def __enter__(self) -> _FakeSocket:
        return self

    def __exit__(self, *args: object) -> bool:
        return False


class _FakeConnections:
    """Monkeypatched socket.create_connection: no network, fixed per-host responses."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, responses: dict[str, bytes | BaseException]) -> None:
        self.calls: list[tuple[str, int]] = []
        self.sockets: list[_FakeSocket] = []

        def create_connection(address: tuple[str, int], timeout: float | None = None) -> _FakeSocket:
            host, port = address
            self.calls.append((host, port))
            response = responses.get(host, OSError("private connection detail"))
            if isinstance(response, BaseException):
                raise response
            sock = _FakeSocket(response)
            self.sockets.append(sock)
            return sock

        monkeypatch.setattr(tls.socket, "create_connection", create_connection)


def _no_weak_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        tls,
        "probe_tls12_weak_ciphers",
        lambda *args, **kwargs: TLS12ProbeResult(
            tls_version="unknown",
            selected_cipher_suite=None,
            selected_cipher_suite_name="unknown",
            weak_cipher_suite=False,
            weak_primitives=(),
        ),
    )


def _no_cert(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    hosts: list[str] = []

    def fetch(host: str, port: int = 443, timeout: float = 5.0) -> None:
        hosts.append(host)

    monkeypatch.setattr(tls, "_fetch_leaf_certificate", fetch)
    return hosts


def _successful_probe() -> TLSProbeResult:
    return TLSProbeResult(
        tls_version="TLS 1.3",
        negotiated_group=GROUP_X25519_MLKEM768,
        is_hello_retry=False,
        effective_host="example.com",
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
        b"\x03\x03" + os.urandom(32) + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack("!H", len(extensions)) + extensions
    )
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs

    parsed = parse_server_hello(record)
    assert parsed.tls_version == "TLS 1.3"
    assert parsed.is_hello_retry is False
    assert parsed.negotiated_group == 0x001D


@pytest.mark.parametrize("suite", [0x0005, 0xC02F, 0x1301])
def test_parse_server_hello_selected_cipher_suite(suite: int) -> None:
    parsed = parse_server_hello(_server_hello_record(suite, extensions=_tls13_extensions()))
    assert parsed.selected_cipher_suite == suite
    assert parsed.tls_version == "TLS 1.3"
    assert parsed.negotiated_group == GROUP_X25519_MLKEM768
    assert parsed.alert is None


def test_parse_tls_alert_level_and_description() -> None:
    fatal = parse_tls_alert(_alert_record(2, 40))
    assert fatal == TLSAlert(2, 40, "fatal", "handshake_failure")
    assert fatal.is_fatal is True
    assert fatal.is_meaningful is True

    warning = parse_tls_alert(_alert_record(1, 0))
    assert warning == TLSAlert(1, 0, "warning", "close_notify")
    assert warning.is_fatal is False
    assert warning.is_meaningful is False

    assert parse_tls_alert(_alert_record(2, 249)) == TLSAlert(2, 249, "fatal", "unknown_249")
    assert parse_tls_alert(b"\x15\x03\x03\x00\x02\x02") == TLSAlert(2, 0, "fatal", "close_notify")
    assert parse_tls_alert(_server_hello_record()) is None
    assert parse_tls_alert(b"") is None


def test_parse_server_hello_alert_is_explicit_result() -> None:
    parsed = parse_server_hello(_alert_record(2, 70, extra=b"encrypted-tail"))
    assert parsed.alert == TLSAlert(2, 70, "fatal", "protocol_version")
    assert parsed.tls_version == "TLS alert"
    assert parsed.negotiated_group is None
    assert parsed.selected_cipher_suite is None


def test_truncated_server_hello_is_bounded_parse_error(monkeypatch: pytest.MonkeyPatch) -> None:
    network = _FakeConnections(monkeypatch, {"example.com": b"\x16\x03\x03\x00\x04\x02\x00\x00\x01"})
    with pytest.raises(ValueError, match="TLS probe failed"):
        probe_tls_pqc("example.com")
    assert network.calls == [("example.com", 443), ("www.example.com", 443)]


def test_www_fallback_on_connection_error_and_scan_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    network = _FakeConnections(
        monkeypatch,
        {
            "example.com": OSError("private connection detail"),
            "www.example.com": _server_hello_record(extensions=_tls13_extensions()),
        },
    )
    _no_weak_probe(monkeypatch)
    cert_hosts = _no_cert(monkeypatch)

    findings = scan_tls_endpoint("example.com", port=8443)

    assert network.calls == [("example.com", 8443), ("www.example.com", 8443)]
    assert b"www.example.com" in network.sockets[0].sent  # SNI uses effective host
    assert cert_hosts == ["www.example.com"]  # certificate fetch uses effective host
    assert findings[0].location == "www.example.com:8443"
    assert findings[0].metadata["www_fallback"] is True
    assert findings[0].metadata["www_fallback_reason"] == "connection_error"
    assert findings[0].metadata["effective_host"] == "www.example.com"
    assert findings[0].metadata["requested_host"] == "example.com"
    assert findings[0].algorithm == "X25519MLKEM768"


@pytest.mark.parametrize(
    ("bare_response", "reason"),
    [
        (EOFError("private eof detail"), "connection_closed"),
        (b"\x17\x03\x03\x00\x02ab", "parse_error"),
        (b"\x16\x03\x03\xff\xff", "parse_error"),  # oversized record is rejected before reading
        (b"", "connection_closed"),
    ],
)
def test_www_fallback_on_eof_and_parse_errors(
    monkeypatch: pytest.MonkeyPatch, bare_response: bytes | BaseException, reason: str
) -> None:
    network = _FakeConnections(
        monkeypatch,
        {"example.com": bare_response, "www.example.com": _server_hello_record(extensions=_tls13_extensions())},
    )

    probe = probe_tls_pqc("example.com")

    assert [host for host, _ in network.calls] == ["example.com", "www.example.com"]
    assert probe.used_www_fallback is True
    assert probe.www_fallback_reason == reason
    assert probe.effective_host == "www.example.com"
    assert probe.negotiated_group == GROUP_X25519_MLKEM768
    assert b"www.example.com" in network.sockets[-1].sent


def test_no_www_prefix_when_host_already_www(monkeypatch: pytest.MonkeyPatch) -> None:
    network = _FakeConnections(monkeypatch, {"www.example.com": OSError("private connection detail")})

    with pytest.raises(ValueError) as excinfo:
        probe_tls_pqc("www.example.com")

    assert [host for host, _ in network.calls] == ["www.example.com"]
    assert "www.www.example.com" not in str(excinfo.value)
    assert "private connection detail" not in str(excinfo.value)  # bounded/private errors
    assert "connection_error" in str(excinfo.value)
    assert tls._www_fallback_host("WWW.example.com") is None
    assert tls._www_fallback_host("192.0.2.1") is None


def test_fatal_alert_produces_explicit_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    alert = TLSAlert(2, 40, "fatal", "handshake_failure")
    monkeypatch.setattr(
        tls,
        "probe_tls_pqc",
        lambda *args, **kwargs: TLSProbeResult("TLS alert", None, False, alert=alert, effective_host="example.com"),
    )
    _no_weak_probe(monkeypatch)
    _no_cert(monkeypatch)

    findings = scan_tls_endpoint("example.com")

    assert len(findings) == 1
    finding = findings[0]
    assert finding.algorithm == "TLS Alert: handshake_failure"
    assert finding.location == "example.com:443"
    assert "handshake_failure" in finding.summary
    assert finding.metadata["tls_alert"] is True
    assert finding.metadata["alert_level"] == 2
    assert finding.metadata["alert_level_name"] == "fatal"
    assert finding.metadata["alert_description"] == 40
    assert finding.metadata["alert_description_name"] == "handshake_failure"
    assert not any("pqc_hybrid_supported" in f.metadata for f in findings)


def test_fatal_alert_from_socket_and_www_host(monkeypatch: pytest.MonkeyPatch) -> None:
    network = _FakeConnections(
        monkeypatch,
        {"example.com": _alert_record(2, 40), "www.example.com": _alert_record(2, 40)},
    )
    _no_weak_probe(monkeypatch)
    _no_cert(monkeypatch)

    findings = scan_tls_endpoint("example.com")

    assert [host for host, _ in network.calls] == ["example.com", "www.example.com"]
    assert len(findings) == 1
    assert findings[0].metadata["tls_alert"] is True
    assert findings[0].metadata["alert_description_name"] == "handshake_failure"


def test_benign_alert_does_not_create_alert_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    alert = TLSAlert(1, 0, "warning", "close_notify")
    monkeypatch.setattr(
        tls,
        "probe_tls_pqc",
        lambda *args, **kwargs: TLSProbeResult("TLS alert", None, False, alert=alert, effective_host="example.com"),
    )
    _no_weak_probe(monkeypatch)
    _no_cert(monkeypatch)

    findings = scan_tls_endpoint("example.com")

    assert len(findings) == 1
    assert findings[0].metadata["pqc_hybrid_supported"] is False
    assert not any(f.metadata.get("tls_alert") for f in findings)


def test_tls12_client_hello_offers_small_bounded_weak_set() -> None:
    hello = build_tls12_client_hello("example.com")
    assert hello[0] == 0x16
    assert b"example.com" in hello  # SNI
    assert 0 < len(WEAK_CIPHER_SUITES) <= 16
    for suite in WEAK_CIPHER_SUITES:
        assert struct.pack("!H", suite) in hello
    assert struct.pack("!H", 0x1301) not in hello  # no TLS 1.3 suites
    assert struct.pack("!H", 0x002B) not in hello  # no supported_versions (TLS 1.2 only)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("TLS_RSA_WITH_RC4_128_SHA", ("RC4", "SHA1")),
        ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", ("3DES", "SHA1")),
        ("TLS_RSA_WITH_NULL_MD5", ("NULL", "MD5")),
        ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", ("EXPORT", "RC4", "MD5")),
        ("TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", ("EXPORT", "DES", "SHA1")),
        ("TLS_RSA_WITH_AES_256_CBC_SHA", ("SHA1",)),
        ("TLS_AES_128_GCM_SHA256", ()),
    ],
)
def test_weak_cipher_primitive_classification(name: str, expected: tuple[str, ...]) -> None:
    assert weak_cipher_primitives(name) == expected


def test_weak_tls12_cipher_detection_and_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    network = _FakeConnections(monkeypatch, {"example.com": _server_hello_record(0x0005)})
    monkeypatch.setattr(tls, "probe_tls_pqc", lambda *args, **kwargs: _successful_probe())
    _no_cert(monkeypatch)

    probe = probe_tls12_weak_ciphers("example.com")

    assert probe.selected_cipher_suite == 0x0005
    assert probe.selected_cipher_suite_name == "TLS_RSA_WITH_RC4_128_SHA"
    assert probe.tls_version == "TLS 1.2"
    assert probe.weak_cipher_suite is True
    assert set(probe.weak_primitives) >= {"RC4", "SHA1"}
    assert struct.pack("!H", 0x0005) in network.sockets[0].sent

    findings = scan_tls_endpoint("example.com")

    weak_findings = [f for f in findings if f.metadata.get("selected_cipher_suite_id") == "0x0005"]
    assert len(weak_findings) == 1
    assert findings[0].metadata["tls12_weak_cipher_suite"] is True
    weak = weak_findings[0]
    assert "RC4" in weak.algorithm
    assert "TLS_RSA_WITH_RC4_128_SHA" in weak.summary
    assert weak.location == "example.com:443"
    assert weak.metadata["selected_cipher_suite"] == "TLS_RSA_WITH_RC4_128_SHA"
    assert weak.metadata["selected_cipher_suite_id"] == "0x0005"
    assert {"RC4", "SHA1"} <= set(weak.metadata["weak_primitives"])
    assert weak.metadata["tls_version"] == "TLS 1.2"
    assert weak.metadata["offered_cipher_suites"] == list(WEAK_CIPHER_SUITES.values())

    evaluated = evaluate_finding(weak)
    assert evaluated.risk_level == RiskLevel.CRITICAL
    assert evaluated.threat_type == QuantumThreatType.CLASSICAL_BROKEN


def test_weak_tls12_probe_handles_alert_without_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    _FakeConnections(monkeypatch, {"example.com": _alert_record(2, 40)})
    monkeypatch.setattr(tls, "probe_tls_pqc", lambda *args, **kwargs: _successful_probe())
    _no_cert(monkeypatch)

    probe = probe_tls12_weak_ciphers("example.com")

    assert probe.weak_cipher_suite is False
    assert probe.selected_cipher_suite is None
    assert probe.alert == TLSAlert(2, 40, "fatal", "handshake_failure")

    findings = scan_tls_endpoint("example.com")
    assert not any(f.metadata.get("tls12_weak_cipher_suite") for f in findings)
    assert findings[0].metadata["tls12_weak_cipher_suite"] is False
    assert findings[0].metadata["tls12_selected_cipher_suite"] == "unknown"


def test_cipher_suite_names_are_bounded() -> None:
    assert cipher_suite_name(0x000A) == "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
    assert cipher_suite_name(0xC02F) == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    assert cipher_suite_name(0xABCD) == "0xabcd"
    assert cipher_suite_name(None) == "unknown"
