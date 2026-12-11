# qguard

**Post-Quantum Cryptography (PQC) readiness & entropy scanner for codebases, certificates, and TLS endpoints.**

`qguard` helps engineering and DevSecOps teams find quantum-vulnerable cryptography (`RSA`, `ECDSA`, `ECDH`, `DSA`, `DH`), weak PRNG usage, and missing PQC hybrid key exchange (`X25519MLKEM768`) in under 60 seconds—without naive regex noise.

---

## Why `qguard`?

1. **Physics-grounded quantum risk scoring:** Separates polynomial-time breaks (**Shor's algorithm** on RSA/ECC + *Harvest Now, Decrypt Later* exposure) from quadratic speedups (**Grover's algorithm** on symmetric keys/hashes) and adjusts severity by context (production vs. tests).
2. **Pure-Python TLS PQC probing:** Sends a custom TLS 1.3 `ClientHello` advertising `X25519MLKEM768` (`0x11ec`) and `X25519Kyber768Draft00` (`0x6399`), so it works even when your host OS or CI runner lacks OpenSSL 3.5+.
3. **AST-based code & entropy auditing:** Inspects Python ASTs for vulnerable cryptographic primitives and non-cryptographic PRNGs (`random`, fixed seeds) in security-sensitive contexts (`token`, `secret`, `key`, `nonce`, `password`, `session`).
4. **CBOM-aligned outputs:** Emits terminal tables, Markdown PR summaries, and CycloneDX 1.6-inspired JSON reports with CI exit gates (`--fail-on`).

---

## Quickstart

### Install (requires Python 3.11+)

```bash
uv sync
```

### 1. Probe a live TLS endpoint for PQC hybrid support

```bash
uv run qguard scan-tls cloudflare.com
```

Example output:

```text
╭─────── qguard — Post-Quantum Readiness Report ────────╮
│ Target: cloudflare.com:443                            │
│ PQC Readiness Score: 85/100                           │
│ Findings: CRITICAL=0  HIGH=1  MEDIUM=0  LOW=0  INFO=1 │
╰───────────────────────────────────────────────────────╯
```

### 2. Scan a repository, certificates, and dependencies

```bash
uv run qguard scan-path .
```

### 3. Export CBOM JSON, SARIF, or Markdown for CI / Pull Requests

```bash
uv run qguard scan-path . --format json > cbom-report.json
uv run qguard scan-path . --format sarif > qguard.sarif
uv run qguard scan-path . --format markdown --fail-on high --exclude vendor/
```

### 4. Use as a GitHub Action

```yaml
- name: PQC Readiness Scan
  uses: ./
  with:
    path: "."
    format: "markdown"
    fail-on: "HIGH"
    comment-pr: "true"
    github-token: ${{ secrets.GITHUB_TOKEN }}
```

---

## What `qguard` Detects

| Scanner | Scope | Examples |
| :--- | :--- | :--- |
| **TLS (`scan-tls`)** | TLS 1.3 PQC hybrid key exchange + leaf cert | `X25519MLKEM768`, `X25519`, `RSA`, `ECDSA-secp256r1` |
| **Certificates & Keys** | `.pem`, `.crt`, `.cer`, `.der`, `.key` | Public key algorithm, bit length, signature hash |
| **Python AST & Entropy** | `.py` source files | `cryptography` / `PyCryptodome` / `jwt` RSA & ECC, `random.*` in auth/token flows, `random.seed(<const>)` |
| **JS/TS (`tree-sitter`)** | `.js`, `.ts`, `.jsx`, `.tsx` | `crypto.generateKeyPair`, `jsonwebtoken`, `Math.random()` in auth/token flows |
| **Go (`tree-sitter-go`)** | `.go` source files | `rsa.GenerateKey`, `ecdsa.GenerateKey`, `sha1`/`md5`, `math/rand` in auth/token flows |
| **Dependencies** | `pyproject.toml`, `requirements*.txt`, `package.json` | Cryptographic libraries requiring PQC-ready upgrades |

---

## Project Layout

```text
src/qguard/
├── cli.py              # Typer CLI (scan-path, scan-tls, version)
├── models.py           # CycloneDX 1.6 CBOM-inspired Pydantic models
├── risk.py             # Shor/Grover/PRNG risk engine & readiness score
├── reporters.py        # Terminal (Rich), JSON, and Markdown renderers
└── scanners/
    ├── certs.py        # X.509 certificate & private key parser
    ├── tls.py          # Pure-Python TLS 1.3 ClientHello PQC prober
    ├── python_ast.py   # Python AST crypto & contextual PRNG scanner
    └── deps.py         # Manifest dependency scanner
docs/
├── PHASE1_PLAN.md      # 4-week MVP engineering plan
└── STRATEGY.md         # Founding strategy & PLG notes (ES)
```

---

## Development

```bash
uv run pytest -v
uv run ruff check .
```

## License

Apache-2.0
