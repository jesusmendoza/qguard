# Real-World TLS PQC Benchmark Sample (`qguard v0.1.0`)

- **Date:** 2026-12-09
- **Sample size:** 10 public domains (0 errors)
- **PQC Hybrid (`X25519MLKEM768`) adoption:** **5 / 10 (50%)**
- **Classical-only (`X25519`) HNDL-exposed:** **5 / 10 (50%)**

| Domain | PQC Readiness Score | PQC Hybrid | Negotiated Group | Leaf Certificate |
| :--- | :---: | :---: | :--- | :--- |
| `cloudflare.com` | 85/100 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `google.com` | 85/100 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `microsoft.com` | 85/100 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `mozilla.org` | 85/100 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `apple.com` | 85/100 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `github.com` | 70/100 | No | `X25519` | `ECDSA-secp256r1 (256b)` |
| `amazon.com` | 70/100 | No | `X25519` | `RSA (2048b)` |
| `wikipedia.org` | 70/100 | No | `X25519` | `ECDSA-secp256r1 (256b)` |
| `stripe.com` | 70/100 | No | `X25519` | `ECDSA-secp256r1 (256b)` |
| `python.org` | 70/100 | No | `X25519` | `RSA (2048b)` |
