# Native JA3 / JA4 in main WAF

## What was added
- `waf/protection/tls_ja3.py` — full ClientHello parser, **JA3** + **JA4** (FoxIO-style TCP)
- `waf/main.py` — on each request, if ClientHello bytes are present, compute fingerprints natively
- `waf/protection/fingerprint.py` — merges native JA3/JA4 into decision (trusted)

## How ClientHello reaches the WAF
Uvicorn does not expose raw ClientHello after TLS is terminated upstream. Provide bytes via trusted edge:

| Header | Value |
|--------|--------|
| `X-Client-Hello` | Base64(TLS ClientHello or TLS record) |
| `X-TLS-Client-Hello` | same |
| `X-JA3-Raw` | same |

Or continue using edge-computed:
- `X-JA3` / `X-JA3-Hash` / `X-JA4` (only trusted from `TRUSTED_PROXY_CIDRS`)

## Decision fields
```json
{
  "ja3_native": {"hash": "...", "string": "...", "source": "native-b64"},
  "ja4_native": {"ja4": "t13d...", "ja4_r": "...", "tls_version": "13"},
  "fingerprint": {"ja3": "...", "ja4": "...", "native": true}
}
```

## Front proxy
`scripts/tls_ja3_front.py` + `deploy/nginx-ja3.conf` can inject headers. Prefer injecting **raw ClientHello (base64)** so the WAF calculates JA3/JA4 itself.
