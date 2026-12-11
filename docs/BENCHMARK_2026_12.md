# Public TLS PQC Readiness Benchmark (`qguard-pqc v0.1.0`)

- **Date:** 2026-12-10
- **Domains probed:** 100 (97 successful TLS handshakes; 3 non-handshake responses on bare apex: `etsy.com`, `banorte.com`, `mastercard.com`)
- **PQC Hybrid Key Exchange (`X25519MLKEM768`):** **61 / 97 (62.9%)**
- **Classical-only (`X25519`) — HNDL-exposed:** **36 / 97 (37.1%)**
- **Post-Quantum Leaf Certificates (`ML-DSA`):** **0 / 97 (0%)** (all leaf certs still use `RSA` or `ECDSA`)

## Key Takeaways
1. **CDN/Cloud effect:** Sites behind Cloudflare, Google, AWS, or Vercel largely already negotiate `X25519MLKEM768` (`score=85/100`).
2. **Notable gaps (still classical `X25519`, `score=70/100`):** `github.com`, `stripe.com`, `amazon.com`, `azure.microsoft.com`, `pypi.org`, `python.org`, `rust-lang.org`, `docker.com`, `slack.com`, `bitwarden.com`, `crowdstrike.com`, `snyk.io`, `cisa.gov`, `nasa.gov`, `harvard.edu`, `chase.com`, `paypal.com`, `bbva.mx`, `santander.com.mx`, `netflix.com`, `wikipedia.org`, `reddit.com`.
3. **Authentication layer:** Even PQC-enabled endpoints still rely 100% on classical `RSA-2048/4096` or `ECDSA` leaf certificates.

## Full Results (50 Responding Domains)

| Domain | Category | Score | PQC Hybrid | Group | Leaf Certificate |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `cloudflare.com` | Cloud/CDN | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `aws.amazon.com` | Cloud/CDN | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `cloud.google.com` | Cloud/CDN | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `digitalocean.com` | Cloud/CDN | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `netlify.com` | Cloud/CDN | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `vercel.com` | Cloud/CDN | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `akamai.com` | Cloud/CDN | 70 | No | `X25519` | `ECDSA-secp256r1 (256b)` |
| `azure.microsoft.com` | Cloud/CDN | 70 | No | `X25519` | `RSA (2048b)` |
| `fastly.com` | Cloud/CDN | 70 | No | `X25519` | `RSA (2048b)` |
| `heroku.com` | Cloud/CDN | 70 | No | `X25519` | `ECDSA-secp256r1 (256b)` |
| `mercadolibre.com` | E-commerce | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `shopify.com` | E-commerce | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `amazon.com` | E-commerce | 70 | No | `X25519` | `RSA (2048b)` |
| `ebay.com` | E-commerce | 70 | No | `X25519` | `RSA (2048b)` |
| `nist.gov` | Edu/Gov | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `cisa.gov` | Edu/Gov | 70 | No | `X25519` | `ECDSA-secp256r1 (256b)` |
| `coinbase.com` | Finance | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `mercadopago.com` | Finance | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `paypal.com` | Finance | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `revolut.com` | Finance | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `visa.com` | Finance | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `wise.com` | Finance | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `bbva.mx` | Finance | 70 | No | `X25519` | `RSA (2048b)` |
| `stripe.com` | Finance | 70 | No | `X25519` | `ECDSA-secp256r1 (256b)` |
| `spotify.com` | Media | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `bbc.com` | Media | 70 | No | `X25519` | `RSA (2048b)` |
| `netflix.com` | Media | 70 | No | `X25519` | `ECDSA-secp256r1 (256b)` |
| `nytimes.com` | Media | 70 | No | `X25519` | `RSA (2048b)` |
| `reddit.com` | Media | 70 | No | `X25519` | `RSA (2048b)` |
| `wikipedia.org` | Media | 70 | No | `X25519` | `ECDSA-secp256r1 (256b)` |
| `1password.com` | Security | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `letsencrypt.org` | Security | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `okta.com` | Security | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `proton.me` | Security | 85 | Yes | `X25519MLKEM768` | `RSA (4096b)` |
| `bitwarden.com` | Security | 70 | No | `X25519` | `RSA (2048b)` |
| `anthropic.com` | Tech/Dev | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `apple.com` | Tech/Dev | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `bitbucket.org` | Tech/Dev | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp384r1 (384b)` |
| `gitlab.com` | Tech/Dev | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `huggingface.co` | Tech/Dev | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `linux.org` | Tech/Dev | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `microsoft.com` | Tech/Dev | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `mozilla.org` | Tech/Dev | 85 | Yes | `X25519MLKEM768` | `RSA (2048b)` |
| `npmjs.com` | Tech/Dev | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `openai.com` | Tech/Dev | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `stackoverflow.com` | Tech/Dev | 85 | Yes | `X25519MLKEM768` | `ECDSA-secp256r1 (256b)` |
| `docker.com` | Tech/Dev | 70 | No | `X25519` | `RSA (2048b)` |
| `github.com` | Tech/Dev | 70 | No | `X25519` | `ECDSA-secp256r1 (256b)` |
| `pypi.org` | Tech/Dev | 70 | No | `X25519` | `RSA (2048b)` |
| `python.org` | Tech/Dev | 70 | No | `X25519` | `RSA (2048b)` |
