"""Exact vectors, hostile inputs and public CLI contracts for token diagnostics."""

import base64
import io
import json
import math
from pathlib import Path

import pytest
from typer import Exit
from typer.testing import CliRunner

from qguard import entropy
from qguard.cli import app
from qguard.entropy import EntropyInputError, analyze_tokens, read_tokens
from qguard.entropy_cli import EntropyFormat, TokenEncoding, scan_entropy

runner = CliRunner()
EXAMPLE = "0000\n0001\n0002\n0000\n"


def test_documented_vector_and_encodings() -> None:
    tokens = read_tokens(io.BytesIO(EXAMPLE.encode()), "hex")
    b64 = b"\r\n".join(base64.b64encode(token) for token in tokens)
    assert read_tokens(io.BytesIO(b64), "base64") == tokens
    report = analyze_tokens(tokens)
    assert report.unique_token_count == 3
    assert report.duplicate_occurrences == report.equal_pairs == 1
    assert report.constant_positions == [0]
    assert report.consecutive_increments.count == 2
    assert report.consecutive_increments.proportion == 2 / 3
    assert report.positions[0].shannon_bits == 0
    assert report.positions[1].shannon_bits == 1.5
    assert report.positions[1].mcv_empirical_bits == 1
    assert report.positions[1].renyi2_bits == pytest.approx(-math.log2(0.375))
    assert report.findings == ["duplicate_tokens", "constant_positions", "consecutive_increments"]


def test_identical_tokens_and_reference_boundary() -> None:
    report = analyze_tokens([bytes(2)] * 4096)
    assert report.sample_status == "reference_sample_met"
    assert report.duplicate_occurrences == 4095
    assert report.equal_pairs == 4096 * 4095 // 2
    assert report.constant_positions == [0, 1]
    assert all(
        position.mcv_empirical_bits == position.renyi2_bits == position.shannon_bits == 0
        for position in report.positions
    )
    assert report.warnings == ["empirical_marginals_only"]


def test_uniform_marginals_keep_counter_and_dependency_limits_visible() -> None:
    report = analyze_tokens([bytes([value, value]) for value in range(256)] * 16)
    assert report.token_count == 4096
    for position in report.positions:
        assert position.shannon_bits == position.mcv_empirical_bits == position.renyi2_bits == 8
    assert "empirical_marginals_only" in report.warnings
    counter = analyze_tokens([bytes([value]) for value in range(256)] * 16)
    assert counter.consecutive_increments.count == 4095  # Includes modular wraparound.


def test_multibyte_counter_carry_discontinuity_and_wrap() -> None:
    values = [0x00FF, 0x0100, 0x0101, 0xFFFF, 0x0000]
    report = analyze_tokens([value.to_bytes(2, "big") for value in values])
    assert report.consecutive_increments.count == 3
    assert report.consecutive_increments.pair_count == 4
    assert report.consecutive_increments.proportion == 0.75


def test_single_token_has_no_distribution_metrics() -> None:
    report = analyze_tokens([b"\xff"])
    assert report.positions == report.constant_positions == []
    assert report.consecutive_increments.proportion is None
    assert report.consecutive_increments.pair_count == 0


@pytest.mark.parametrize(
    ("data", "encoding", "code", "line"),
    [
        (b"", "hex", "empty_input", None),
        (b"00\n\n", "hex", "empty_token", 2),
        (b"\n", "base64", "empty_token", 1),
        (b"00\nSECRET", "hex", "invalid_encoding", 2),
        (b"00 ", "hex", "invalid_encoding", 1),
        (b"0", "hex", "invalid_encoding", 1),
        (b"00\r", "hex", "invalid_encoding", 1),
        (b"\xff\n", "hex", "invalid_encoding", 1),
        (b"00\n0001", "hex", "mixed_token_lengths", 2),
        (b"AA", "base64", "invalid_encoding", 1),
        (b"AB==", "base64", "invalid_encoding", 1),  # Nonzero padding bits.
        (b"AAAA=", "base64", "invalid_encoding", 1),
        (b"AA==\nA A==", "base64", "invalid_encoding", 2),
        (b"_w==", "base64", "invalid_encoding", 1),
        (b"====", "base64", "invalid_encoding", 1),
    ],
)
def test_strict_invalid_inputs(data: bytes, encoding: str, code: str, line: int | None) -> None:
    with pytest.raises(EntropyInputError) as caught:
        read_tokens(io.BytesIO(data), encoding)
    assert caught.value.code == code
    assert caught.value.line == line
    assert "SECRET" not in str(caught.value)


def test_hex_case_and_line_terminators() -> None:
    assert read_tokens(io.BytesIO(b"Ff\r\nff\n"), "hex") == [b"\xff", b"\xff"]
    assert read_tokens(io.BytesIO(b"00"), "hex") == [b"\x00"]


@pytest.mark.parametrize("encoding", ["hex", "base64"])
def test_token_size_boundary(encoding: str) -> None:
    encode = bytes.hex if encoding == "hex" else base64.b64encode
    valid = encode(bytes(256))
    invalid = encode(bytes(257))
    if encoding == "hex":
        valid, invalid = valid.encode(), invalid.encode()
    assert read_tokens(io.BytesIO(valid + b"\r\n"), encoding) == [bytes(256)]
    with pytest.raises(EntropyInputError, match="token_size_limit"):
        read_tokens(io.BytesIO(invalid), encoding)


def test_limits_and_bounded_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(entropy, "MAX_TOKENS", 2)
    assert len(read_tokens(io.BytesIO(b"00\n00"), "hex")) == 2
    with pytest.raises(EntropyInputError, match="token_count_limit"):
        read_tokens(io.BytesIO(b"00\n00\n00"), "hex")
    monkeypatch.setattr(entropy, "MAX_INPUT_BYTES", 3)
    assert read_tokens(io.BytesIO(b"00\n"), "hex") == [bytes(1)]
    with pytest.raises(EntropyInputError, match="input_size_limit"):
        read_tokens(io.BytesIO(b"00\n00"), "hex")
    monkeypatch.setattr(entropy, "MAX_INPUT_BYTES", 64 * 1024 * 1024)
    stream = io.BytesIO(b"A" * 100_000)
    with pytest.raises(EntropyInputError, match="token_size_limit"):
        read_tokens(stream, "hex")
    assert stream.tell() == 515


@pytest.mark.parametrize(
    ("options", "exit_code", "failures"),
    [
        ([], 0, []),
        (["--fail-on-duplicates"], 1, ["duplicates"]),
        (["--require-samples", "4096"], 3, ["sample_count"]),
        (["--fail-on-duplicates", "--require-samples", "4096"], 3, ["duplicates", "sample_count"]),
        (["--require-samples", "4"], 0, []),
    ],
)
def test_cli_stdin_policies(options: list[str], exit_code: int, failures: list[str]) -> None:
    result = runner.invoke(app, ["scan-entropy", "-", "--encoding", "hex", "--format", "json", *options], input=EXAMPLE)
    assert result.exit_code == exit_code, result.output
    report = json.loads(result.stdout)
    assert report["policy_failures"] == failures
    assert report["sample_status"] == "insufficient_sample"
    assert result.stderr == ""


def test_cli_file_terminal_and_json(tmp_path: Path) -> None:
    path = tmp_path / "batch.hex"
    path.write_text(EXAMPLE)
    result = runner.invoke(app, ["scan-entropy", str(path), "--encoding", "hex"])
    assert result.exit_code == 0, result.output
    assert "Constant positions" in result.stdout and "[0]" in result.stdout
    assert "sampling uncertainty" in result.stdout
    result = runner.invoke(app, ["scan-entropy", str(path), "--encoding", "hex", "-f", "json"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["token_count"] == 4


def test_successful_reports_omit_token_contents() -> None:
    secret = b"SECRET_TOKEN_123"
    other = b"PUBLIC_TOKEN_456"
    data = b"\n".join(token.hex().encode() for token in (secret, other)) + b"\n"
    for fmt in ("terminal", "json"):
        result = runner.invoke(app, ["scan-entropy", "-", "--encoding", "hex", "--format", fmt], input=data)
        assert result.exit_code == 0, result.output
        assert secret.decode() not in result.output
        assert secret.hex() not in result.output
        assert base64.b64encode(secret).decode() not in result.output


@pytest.mark.parametrize("fmt", ["terminal", "json"])
def test_late_invalid_input_is_private_and_precedes_policies(fmt: str) -> None:
    result = runner.invoke(
        app,
        [
            "scan-entropy",
            "-",
            "--encoding",
            "hex",
            "--format",
            fmt,
            "--fail-on-duplicates",
            "--require-samples",
            "4096",
        ],
        input="00\n00\nprivate-token-SECRET\n",
    )
    assert result.exit_code == 2
    assert "SECRET" not in result.output and "private-token" not in result.output
    if fmt == "json":
        assert json.loads(result.stdout) == {
            "schema_version": "1",
            "error": {"code": "invalid_encoding", "line": 3},
        }
        assert result.stderr == ""
    else:
        assert result.stdout == ""
        assert "invalid_encoding" in result.stderr


@pytest.mark.parametrize(
    "format_args",
    [
        ["--format=json"],
        ["--format", "json"],
        ["-f", "json"],
        ["-fjson"],
        ["-f=json"],
    ],
)
@pytest.mark.parametrize(
    "arguments",
    [
        ["-", "--encoding", "unknown"],
        ["-", "--encoding", "hex", "--require-samples", "0"],
        ["-", "--encoding", "hex", "--require-samples", "100001"],
        ["-", "--encoding", "hex", "--require-samples", "SECRET"],
        ["-", "--encoding", "hex", "--unknown"],
        ["-", "--encoding"],
        ["-", "--require-samples", "3"],
        ["--encoding", "hex"],
    ],
)
def test_json_argument_errors(format_args: list[str], arguments: list[str]) -> None:
    result = runner.invoke(app, ["scan-entropy", *format_args, *arguments])
    assert result.exit_code == 2, result.output
    assert json.loads(result.stdout)["error"]["code"] == "invalid_arguments"
    assert "SECRET" not in result.output
    assert result.stderr == ""


def test_last_effective_format_controls_argument_errors() -> None:
    result = runner.invoke(app, ["scan-entropy", "--format=json", "--format=terminal", "--bogus"])
    assert result.exit_code == 2
    assert not result.stdout.lstrip().startswith("{")

    result = runner.invoke(app, ["scan-entropy", "--format=terminal", "--format=json", "--bogus"])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["error"]["code"] == "invalid_arguments"


def test_end_of_options_marker_hides_format_from_error_mode_detection() -> None:
    result = runner.invoke(app, ["scan-entropy", "--", "--format=json"])
    assert result.exit_code == 2
    assert not result.stdout.lstrip().startswith("{")


@pytest.mark.parametrize(
    "arguments",
    [
        ["--format=json", "--encoding", "--format=terminal"],
        ["--format=json", "--require-samples", "--format=terminal"],
        ["--format=json", "--encoding", "-f", "terminal"],
        ["--format=json", "--require-samples", "-f=terminal"],
    ],
)
def test_option_looking_values_do_not_change_error_format(arguments: list[str]) -> None:
    result = runner.invoke(app, ["scan-entropy", *arguments])
    assert result.exit_code == 2, result.output
    assert json.loads(result.stdout)["error"]["code"] == "invalid_arguments"
    assert result.stderr == ""


def test_read_errors_are_private(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan-entropy", str(tmp_path / "SECRET"), "--encoding", "hex", "-f", "json"])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["error"]["code"] == "read_error"
    assert "SECRET" not in result.output


def test_stream_failure_emits_no_partial_report(monkeypatch: pytest.MonkeyPatch) -> None:
    class BrokenStream(io.BytesIO):
        def readline(self, size: int = -1) -> bytes:
            if self.tell():
                raise OSError("SECRET")
            return super().readline(size)

    class Input:
        buffer = BrokenStream(b"00\n00\n")

    monkeypatch.setattr("qguard.entropy_cli.sys.stdin", Input())

    output = io.StringIO()
    monkeypatch.setattr("sys.stdout", output)
    with pytest.raises(Exit) as caught:
        scan_entropy("-", TokenEncoding.HEX, EntropyFormat.JSON, True, 4096)
    assert caught.value.exit_code == 2
    assert json.loads(output.getvalue()) == {"schema_version": "1", "error": {"code": "read_error"}}
