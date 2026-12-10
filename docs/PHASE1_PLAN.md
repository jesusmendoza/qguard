# Phase 1 Plan — `qguard` MVP (Weeks 1–4)

## Scope (v0.1)
- **Code Scanning (AST):** Python (`ast`) and JS/TS (`tree-sitter`) — no naive regex.
- **Certificates & Keys:** `.pem`, `.crt`, `.cer`, `.der`, `.key` parsed via `cryptography`.
- **Dependencies:** `requirements*.txt`, `pyproject.toml`, `package.json`.
- **External TLS:** Pure-Python `ClientHello` prober to inspect TLS version, leaf cert, and PQC hybrid key exchange (`X25519MLKEM768` / `0x11ec`, `X25519Kyber768Draft00` / `0x6399`) without depending on host OpenSSL 3.5+.
- **Differentiators:**
  - Physics-grounded quantum risk classification (Shor vs. Grover, HNDL context, test-context downgrade).
  - Contextual PRNG/entropy audit (`random`, `Math.random`, constant seeds in security-sensitive contexts).
- **Outputs:** Terminal (`rich`), JSON (CBOM-aligned), Markdown (PR summary), CI exit codes (`--fail-on`).

## Out of Scope (v0.2+)
- Go, Java, Rust, C/C++, C# AST scanners.
- Password-protected `.p12`/`.pfx`, HSMs, cloud KMS.
- Full NIST SP 800-90B/800-22 statistical test suites on binary streams.
- SARIF, PDF reports, SaaS Dashboard, Slack/Jira integrations.

## Weekly Milestones
1. **Week 1:** Repo scaffold (`uv`, Python 3.11+), CBOM data models, `RiskEngine`, `CertScanner`, `TLSScanner`, CLI + Terminal/JSON output.
2. **Week 2:** `PythonASTScanner`, `JSTreeSitterScanner`, `DepsScanner`, `EntropyScanner`, unit test suite.
3. **Week 3:** Markdown PR reporter, `--fail-on` CI flags, `Dockerfile`, `action.yml`, English `README.md`.
4. **Week 4:** Benchmark against 15–20 real OSS repos and 20 public domains; calibrate false positives.
