# qguard

[![PyPI version](https://img.shields.io/pypi/v/qguard-pqc.svg)](https://pypi.org/project/qguard-pqc/)
[![Python versions](https://img.shields.io/pypi/pyversions/qguard-pqc.svg)](https://pypi.org/project/qguard-pqc/)
[![CI](https://github.com/jesusmendoza/qguard/actions/workflows/ci.yml/badge.svg)](https://github.com/jesusmendoza/qguard/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**Post-Quantum Cryptography (PQC) readiness & entropy scanner for codebases, certificates, and TLS endpoints.**

`qguard` helps engineering and DevSecOps teams find quantum-vulnerable cryptography (`RSA`, `ECDSA`, `ECDH`, `DSA`, `DH`), weak PRNG usage, and missing PQC hybrid key exchange (`X25519MLKEM768`) in under 60 seconds—without naive regex noise.

![qguard scan-tls demo](assets/demo.svg)

---

## Why `qguard`?

1. **Physics-grounded quantum risk scoring:** Separates polynomial-time breaks (**Shor's algorithm** on RSA/ECC + *Harvest Now, Decrypt Later* exposure) from quadratic speedups (**Grover's algorithm** on symmetric keys/hashes) and adjusts severity by context (production vs. tests).
2. **Pure-Python TLS PQC probing:** Sends a custom TLS 1.3 `ClientHello` advertising `X25519MLKEM768` (`0x11ec`) and `X25519Kyber768Draft00` (`0x6399`), so it works even when your host OS or CI runner lacks OpenSSL 3.5+.
3. **AST-based code & entropy auditing:** Inspects Python, JavaScript, TypeScript, Go, and Java source for vulnerable cryptography and non-cryptographic PRNGs in security-sensitive contexts.
4. **CBOM-aligned outputs:** Emits terminal tables, Markdown PR summaries, and CycloneDX 1.6-inspired JSON reports with CI exit gates (`--fail-on`).

---

## Quickstart

### Install (requires Python 3.11+)

```bash
pip install qguard-pqc
```

Or run directly without a permanent install using [`uv`](https://docs.astral.sh/uv/):

```bash
uvx --from qguard-pqc qguard scan-tls cloudflare.com
```

### 1. Probe a live TLS endpoint for PQC hybrid support

```bash
qguard scan-tls cloudflare.com
```

`scan-tls` retries with `www.<host>` if the bare hostname fails, reports TLS Alerts, and flags weak TLS 1.2 cipher suites.

### 2. Scan a repository, certificates, and dependencies

```bash
qguard scan-path .
```

### 3. Export CBOM JSON, SARIF, or Markdown for CI / Pull Requests

```bash
qguard scan-path . --format json > cbom-report.json
qguard scan-path . --format sarif > qguard.sarif
qguard scan-path . --format markdown --fail-on HIGH --exclude vendor/
```

### 4. Use as a GitHub Action

```yaml
- name: PQC Readiness Scan
  id: scan
  uses: jesusmendoza/qguard@v0.3.1
  with:
    command: "scan-path"
    path: "."
    format: "markdown"
    fail-on: "HIGH"
    comment-pr: "true"
    github-token: ${{ secrets.GITHUB_TOKEN }}
```

Subsequent steps can read the report from `${{ steps.scan.outputs.report-file }}` relative to the workspace. Use `format: "markdown"` for PR comments.

The Action supports `scan-path`, `scan-tls` and `scan-entropy`, plus `markdown`, `json`, `terminal` and `sarif` reports. For token diagnostics:

```yaml
- name: Token entropy diagnostics
  uses: jesusmendoza/qguard@v0.3.1
  with:
    command: "scan-entropy"
    entropy-path: "tokens.hex"
    entropy-encoding: "hex"
    format: "json"
    entropy-fail-on-duplicates: "true"
    entropy-require-samples: "4096"
```

### 5. Analyze a batch of tokens

Use a file containing one hex or standard base64 token per line. Tokens must have equal decoded lengths.

```bash
uv run qguard scan-entropy tokens.hex --encoding hex
uv run qguard scan-entropy tokens.b64 --encoding base64 --format json
cat tokens.hex | uv run qguard scan-entropy - --encoding hex --format json --fail-on-duplicates --require-samples 4096
```

The report includes full-token duplicates, constant byte positions, empirical Shannon, MCV and Rényi-2 metrics per position, and consecutive big-endian counter increments. Reports contain aggregate diagnostics and byte indices. Input errors identify the line using a diagnostic code.

Exit codes are `0` for completed analysis with satisfied policies, `1` for duplicates when requested, `2` for invalid input or read errors, and `3` for fewer tokens than `--require-samples`. Input errors take precedence, followed by the sample-count policy and duplicate policy. JSON mode also returns structured input and argument errors.

The 4096-token sample reference is provisional. Empirical marginal metrics have sampling uncertainty and can miss dependencies and predictable generators. Generator security also requires reviewing its implementation and randomness sources. Limits are 64 MiB of encoded input, 100,000 tokens and 256 decoded bytes per token.

---

## What `qguard` Detects

| Scanner | Scope | Examples |
| :--- | :--- | :--- |
| **TLS (`scan-tls`)** | TLS 1.3 PQC hybrid key exchange + leaf cert | `X25519MLKEM768`, `X25519`, `RSA`, `ECDSA-secp256r1` |
| **Certificates & Keys** | `.pem`, `.crt`, `.cer`, `.der`, `.key` | Public key algorithm, bit length, signature hash |
| **Python AST & Entropy** | `.py` source files | `cryptography` / `PyCryptodome` / `jwt` RSA & ECC, `random.*` in auth/token flows, `random.seed(<const>)` |
| **JS/TS (`tree-sitter`)** | `.js`, `.ts`, `.jsx`, `.tsx` | `crypto.generateKeyPair`, `jsonwebtoken`, `Math.random()` in auth/token flows |
| **Go (`tree-sitter-go`)** | `.go` source files | RSA/ECDSA key generation, signing and verification, `sha1`/`md5`, `math/rand` in auth/token flows |
| **Java (`tree-sitter-java`)** | `.java` source files | RSA, EC, DSA and DH in JCA factories, legacy ciphers and digests, `Random` and other weak PRNGs in token/key generation |
| **Dependencies** | `pyproject.toml`, `requirements*.txt`, `package.json` | Cryptographic libraries requiring PQC-ready upgrades |

Go files ending in `_test.go` receive the severity adjustments used for test code. The readiness score reflects findings outside test code. Test findings remain visible in reports and follow the chosen `--fail-on` severity.

### Java source scanning

```bash
uv run qguard scan-path path/to/java-project/src/main/java --format sarif > qguard-java.sarif
```

The Java scanner reads source directly and needs no JDK. Crypto rules resolve literal algorithm names, string constants in scanned source files, and simple helpers within the same class. A helper can return a constant or forward an algorithm argument to a standard JCA factory. PRNG rules look for security-sensitive identifiers around `Random` and `SplittableRandom` constructors, `ThreadLocalRandom.current()`, and `Math.random()`. Review the use of MD5 and SHA-1 at the call site, since these digests can also appear in diagnostic fingerprints.

---

## OSS Benchmark (16 Real Repositories)

Audited on 16 popular open-source repositories across 4 languages (`pyjwt`, `paramiko`, `httpx`, `requests`, `node-jsonwebtoken`, `jose`, `express`, `fastify`, `golang-jwt/jwt`, `caddy`, `gin`, `mkcert`, `jjwt`, `java-jwt`, `scribejava`, `commons-codec`):

| Metric | Result |
| :--- | :--- |
| **Total scan time (16 repos)** | **6.20 s** (median 0.27 s/repo, max 0.98 s) |
| **Crashes / parse errors** | **0** |
| **Actionable (`CRITICAL` + `HIGH`) precision** | **100% (26 / 26)** true production findings |
| **Overall detection false-positive rate** | **1.57% (3 / 191)** (all `LOW` PRNG heuristics in tests) |

---

## Project Layout

```text
src/qguard/
├── cli.py              # Typer CLI (scan-path, scan-tls, scan-entropy, version)
├── entropy.py          # Bounded token batch parsing and empirical diagnostics
├── entropy_cli.py      # scan-entropy reports and CI policies
├── models.py           # CycloneDX 1.6 CBOM-inspired Pydantic models
├── risk.py             # Shor/Grover/PRNG risk engine & readiness score
├── reporters.py        # Terminal (Rich), JSON, Markdown and SARIF renderers
└── scanners/
    ├── certs.py        # X.509 certificate & private key parser
    ├── deps.py         # Manifest dependency scanner
    ├── go_ast.py       # Go (tree-sitter-go) scanner
    ├── java_ast.py     # Java JCA & contextual PRNG scanner
    ├── java_values.py  # Java constant/helper resolution
    ├── js_ast.py       # JS/TS (tree-sitter) scanner
    ├── python_ast.py   # Python AST crypto & contextual PRNG scanner
    └── tls.py          # Pure-Python TLS PQC prober (www fallback, alerts, weak ciphers)
scripts/
└── calibrate_entropy.py # Reproducible entropy calibration harness
tests/                  # Unit and CLI regression tests
```

---

## Development

```bash
uv run pytest -v
uv run ruff check .
```

CI runs the suite on Python 3.11 and 3.12; releases run Ruff and tests before publishing to PyPI.

## License

Apache-2.0
