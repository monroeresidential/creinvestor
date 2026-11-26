---
id: cryptography
title: Cryptography & Test Vectors
sidebar_position: 2
---

# Cryptography & Data Protection (`v1`)

All cryptographic primitives live in the pure, runtime-independent module `src/server/crypto/` built exclusively on WebCrypto (`crypto.subtle`) and verified against independently generated OpenSSL test vectors in `test/crypto.test.ts`.

## Key Hierarchy (HKDF-SHA256)

Every `ENCRYPTION_MASTER_KEY` must be a **32-byte cryptographically random base64 secret** (printable-ASCII passphrases and low-entropy inputs are rejected). Domain-separated subkeys are derived via HKDF-SHA256 using UTF-8 salt `creinvestor-hkdf-v1`:

| Purpose | HKDF Info | Primitive |
| --- | --- | --- |
| Key Fingerprint Check | `creinvestor/v1/key-fingerprint` | HMAC-SHA256 over `creinvestor-key-check-v1` |
| Field-Level PII Encryption | `creinvestor/v1/field/<table>.<column>` | AES-256-GCM (96-bit random nonce, row-UUID AAD) |
| Document DEK Wrapping (`w1`) | `creinvestor/v1/kek` | AES-256-GCM (96-bit random nonce, `docId` + `kv` AAD) |
| Document Metadata MAC (`m1`) | `creinvestor/v1/doc-meta-mac` | HMAC-SHA256 (injective nullable encoding) |
| Audit Chain Entry HMAC | `creinvestor/v1/audit-chain` | HMAC-SHA256 |

## Field-Level PII Encryption (`f1.k{N}:`)

Encrypted D1 columns (`investor_profiles.tax_id_enc`, `users.totp_secret_enc`, `firm_settings.turnstile_secret_key_enc`, `bank_accounts.routing_number_enc`, `bank_accounts.account_number_enc`, `webhooks.signing_secret_enc`) use:

- **Format**: `f1.k<version>:<base64(nonce12 || ciphertext || tag16)>`
- **AAD (UTF-8)**: `f1|<table>.<column>|row:<lowercase-uuid>`
- **No Full-TIN Blind Index**: `investor_profiles` stores only masked last-4 digits (`tax_id_last4`) alongside `tax_id_enc` so a D1 dump cannot be queried for known SSNs/EINs.

## Chunked STREAM Document Container (`CREE` v1)

Every uploaded PDF or gallery image is encrypted in streaming chunks inside the Worker before `DOCS_BUCKET.put(...)`:

- **Header (17 bytes)**: `"CREE" (4B) || 0x01 (1B) || chunkSize uint32BE (4B) || noncePrefix (8B)`
- **Chunk Count**: `max(1, ceil(L / S))` (empty file = 1 final chunk; exact multiple = `L / S` chunks with no trailing empty chunk).
- **Per-Chunk Nonce (12 bytes)**: `noncePrefix (8B) || chunkIndex uint32BE (4B)`
- **Per-Chunk AAD (UTF-8)**: `v1|doc:{docId}|cs:{chunkSize}|chunk:{i}|final:{0|1}`
- **Immutable Chunk AAD & Zeroed DEKs**: Because chunk AAD binds only immutable container fields, master key rotation only re-wraps D1 `wrapped_dek` and recomputes `meta_mac` — R2 ciphertext blobs under WORM Bucket Lock never need rewriting. Raw DEK buffers are zeroed (`dekRaw.fill(0)`) immediately after wrapping or streaming.

## Reference OpenSSL Test Vectors (`v1`)

All vectors below use Master Key `v1` = `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` (base64 `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=`):

### 1. Key Fingerprint
```text
b6d9b57a29edbdd6dd0308bdf8faf507aba38f1a4c0e0a06534dcb142985e00c
```

### 2. Field-Level Encryption (`investor_profiles.tax_id`)
- Row ID: `11111111-1111-4111-8111-111111111111`, Nonce: `a0a1a2a3a4a5a6a7a8a9aaab`, Plaintext: `12-3456789`
```text
f1.k1:oKGio6Slpqeoqaqr7wcezKQu7G1WJ7vpA6jwmd5E6j3oN36WZ+c=
```

### 3. Document DEK Wrapping (`w1`)
- Doc ID: `22222222-2222-4222-8222-222222222222`, Key Version: `1`, DEK: `8081..9f`, Nonce: `b0b1..bb`
```text
w1.k1:sLGys7S1tre4ubq7Ngk91CSfs4KVD1vRuE0XROV7hRi0yT+5GxOuBt9Gg57n/9o3Nit/D23H2yqgC9R9
```

### 4. Metadata MAC (`m1`, Injective Nullable Encoding)
- Profile-bound (`profileId = 11111111-1111-4111-8111-111111111111`, `cat = tax_k1`):
  `m1.k1:b66e365915c32884dcfcea88793756b39b0170e10a3e013b702c4eb69d6624a3`
- Offering-wide (`profileId = null`, `cat = offering`):
  `m1.k1:87fce03441eb1bd3769e393310ec29d2fbc5da2deea3ac918961f21a956e6066`

### 5. `CREE` v1 Ciphertext SHA-256 (`chunkSize = 65536`, `noncePrefix = c0c1c2c3c4c5c6c7`)

| Case | Plaintext Bytes | Encrypted Bytes | Ciphertext SHA-256 (hex) |
| --- | ---: | ---: | --- |
| Empty file | `0` | `33` | `c2ab0ecb7795805560c28c010b0616c8e1a6f0e0200f139394b79831622ca2f6` |
| `"K-1 Tax Form\n"` | `13` | `46` | `0c8f6265a0505753e92406b3363ff0a12ec4aea99b73ddad3bbc588a19cb7a4f` |
| Exact 1-chunk (`i & 0xff`) | `65536` | `65569` | `b8fd275e8dc800760afc56bf3d3de648013e5c13385b7bfe62765c52460b81d7` |
| Multi-chunk (`(i * 7) & 0xff`) | `65553` | `65602` | `8eb31542509075bbe3b425323af1cc377586670026dfd75c2d3e9140593662e6` |

### 6. Audit Hash Chain Entry (`v1`)
- Prev Hash: `0000...0000`, `seq: 1`, `ts: 2026-11-26T15:00:00.000Z`, `actor: usr_admin`, `action: doc.download`, `meta: {"category":"tax_k1","taxYear":2025}`
```text
40deb5b5acaac36f9ce48c2ea57965188ee530f9a8c22b1740a3af8617f081d7
```
