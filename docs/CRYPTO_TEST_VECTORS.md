# CREInvestor Cryptographic Specification & Test Vectors (`v1`)

These reference test vectors were independently generated with OpenSSL (`node:crypto`) and are verified byte-for-byte in [`test/crypto.test.ts`](../test/crypto.test.ts) inside Cloudflare `workerd`. Any future implementation or offline recovery tool must reproduce these exact outputs.

## Common Parameters

- **HKDF Algorithm**: HKDF-SHA256
- **HKDF Salt (UTF-8)**: `creinvestor-hkdf-v1`
- **Master Key `v1` (32 bytes, hex)**: `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- **Master Key `v1` (base64)**: `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=`

---

## Vector 1: Key Fingerprint

- **HKDF Info**: `creinvestor/v1/key-fingerprint` (32-byte HMAC-SHA256 key)
- **Message (UTF-8)**: `creinvestor-key-check-v1`
- **Expected Fingerprint (hex)**:
  ```text
  b6d9b57a29edbdd6dd0308bdf8faf507aba38f1a4c0e0a06534dcb142985e00c
  ```

---

## Vector 2: Field-Level PII Encryption (`f1`)

- **HKDF Info**: `creinvestor/v1/field/investor_profiles.tax_id` (AES-256-GCM key)
- **Row ID (lowercase canonical UUID)**: `11111111-1111-4111-8111-111111111111`
- **AAD (UTF-8)**: `f1|investor_profiles.tax_id|row:11111111-1111-4111-8111-111111111111`
- **Nonce (12 bytes, hex)**: `a0a1a2a3a4a5a6a7a8a9aaab`
- **Plaintext (UTF-8)**: `12-3456789`
- **Expected Output**:
  ```text
  f1.k1:oKGio6Slpqeoqaqr7wcezKQu7G1WJ7vpA6jwmd5E6j3oN36WZ+c=
  ```

---

## Vector 3: Document DEK Wrapping (`w1`)

- **HKDF Info**: `creinvestor/v1/kek` (AES-256-GCM key)
- **Document ID**: `22222222-2222-4222-8222-222222222222`
- **Key Version**: `1`
- **DEK (32 bytes, hex)**: `808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f`
- **Wrap Nonce (12 bytes, hex)**: `b0b1b2b3b4b5b6b7b8b9babb`
- **AAD (UTF-8)**: `v1|dek|doc:22222222-2222-4222-8222-222222222222|kv:1`
- **Expected Wrapped DEK**:
  ```text
  w1.k1:sLGys7S1tre4ubq7Ngk91CSfs4KVD1vRuE0XROV7hRi0yT+5GxOuBt9Gg57n/9o3Nit/D23H2yqgC9R9
  ```

---

## Vector 4: Document Metadata MAC (`m1`, Injective Nullable Encoding)

Nullable fields encode `null` as `~` and non-null strings as `s:<value>` (distinguishing `null` from `""`).

- **HKDF Info**: `creinvestor/v1/doc-meta-mac` (HMAC-SHA256 key)
- **4a. Profile-bound document** (`profileId = "11111111-1111-4111-8111-111111111111"`):
  - Canonical Message: `v1|doc-meta|doc:22222222-2222-4222-8222-222222222222|profile:s:11111111-1111-4111-8111-111111111111|cat:tax_k1|r2:enc/22222222-2222-4222-8222-222222222222|dek:w1.k1:sLGys7S1tre4ubq7Ngk91CSfs4KVD1vRuE0XROV7hRi0yT+5GxOuBt9Gg57n/9o3Nit/D23H2yqgC9R9`
  - Expected MAC: `m1.k1:b66e365915c32884dcfcea88793756b39b0170e10a3e013b702c4eb69d6624a3`
- **4b. Offering-wide document** (`profileId = null`, `category = "offering"`):
  - Canonical Message: `v1|doc-meta|doc:22222222-2222-4222-8222-222222222222|profile:~|cat:offering|r2:enc/22222222-2222-4222-8222-222222222222|dek:w1.k1:sLGys7S1tre4ubq7Ngk91CSfs4KVD1vRuE0XROV7hRi0yT+5GxOuBt9Gg57n/9o3Nit/D23H2yqgC9R9`
  - Expected MAC: `m1.k1:87fce03441eb1bd3769e393310ec29d2fbc5da2deea3ac918961f21a956e6066`

---

## Vector 5: Chunked STREAM Document Container (`CREE` v1)

- **Header Layout (17 bytes)**: `magic "CREE" (4B) || version 0x01 (1B) || chunkSize uint32BE (4B) || noncePrefix (8B)`
- **Chunk Count**: `max(1, ceil(L / S))` (empty file = 1 empty final chunk; exact multiple = `L / S` chunks with no trailing empty chunk)
- **Chunk Nonce (12 bytes)**: `noncePrefix (8B) || chunkIndex uint32BE (4B)`
- **Chunk AAD (UTF-8)**: `v1|doc:{docId}|cs:{chunkSize}|chunk:{i}|final:{0|1}`
- **Parameters**: `docId = 22222222-2222-4222-8222-222222222222`, `chunkSize = 65536`, `noncePrefix = c0c1c2c3c4c5c6c7`, `DEK = 8081..9f`

| Case | Plaintext Length (`L`) | Encrypted Length | Ciphertext SHA-256 (hex) |
| --- | ---: | ---: | --- |
| **5a. Empty file** | `0` | `33` | `c2ab0ecb7795805560c28c010b0616c8e1a6f0e0200f139394b79831622ca2f6` |
| **5b. Small file** (`"K-1 Tax Form\n"`) | `13` | `46` | `0c8f6265a0505753e92406b3363ff0a12ec4aea99b73ddad3bbc588a19cb7a4f` |
| **5c. Exact 1-chunk multiple** (`byte[i] = i & 0xff`) | `65536` | `65569` | `b8fd275e8dc800760afc56bf3d3de648013e5c13385b7bfe62765c52460b81d7` |
| **5d. Multi-chunk** (`byte[i] = (i * 7) & 0xff`) | `65553` | `65602` | `8eb31542509075bbe3b425323af1cc377586670026dfd75c2d3e9140593662e6` |

- **5a Full Container (hex)**: `435245450100010000c0c1c2c3c4c5c6c714af8496950782d46c2e46c83b143232`
- **5b Full Container (hex)**: `435245450100010000c0c1c2c3c4c5c6c724946161618ceb274d8128fbfdbebe4ed5cf753b2b2391b086426f667f`

---

## Vector 6: Audit Hash Chain Entry (`v1`, Injective Fields & Strict JSON Metadata)

- **HKDF Info**: `creinvestor/v1/audit-chain` (HMAC-SHA256 key)
- **Prev Hash**: `0000000000000000000000000000000000000000000000000000000000000000`
- **Canonical Input**: `0000000000000000000000000000000000000000000000000000000000000000|v1|seq:1|ts:2026-11-26T15:00:00.000Z|actor:s:usr_admin|role:s:sponsor_admin|action:doc.download|target_type:document|target_id:s:22222222-2222-4222-8222-222222222222|meta:{"category":"tax_k1","taxYear":2025}`
- **Expected Entry Hash (hex)**:
  ```text
  40deb5b5acaac36f9ce48c2ea57965188ee530f9a8c22b1740a3af8617f081d7
  ```
