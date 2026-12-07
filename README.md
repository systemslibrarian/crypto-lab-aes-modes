# crypto-lab-aes-modes

## What It Is

CFB-128 and CFB-8 extend the stream-mode comparison with ciphertext feedback, error propagation, segment resynchronisation, IV-reuse leakage and a known-block rewrite. These are confidentiality-only modes.

This project is an interactive demo of `AES-128` and `AES-256` used with `ECB`, `CBC`, `CTR`, `OFB`, `CFB`, `GCM`, and `CCM`, along with a live CBC padding oracle attack. AES is a **symmetric** block cipher, and the mode determines whether you get confidentiality only (`ECB`, `CBC`, `CTR`, `OFB`, `CFB`) or authenticated encryption (`GCM`, `CCM`). These modes solve the practical problem of encrypting messages longer than one block while handling IVs/nonces and, in the AEAD cases, integrity for ciphertext and `AAD`. The demo is educational: it shows real behavior and failure cases, but it is not a new cryptographic protocol.

## When to Use It

- **Use `GCM` for general-purpose application and transport encryption.** It gives confidentiality and authenticity together, which is why the demo marks it as the recommended default.
- **Use `CCM` in constrained or embedded environments that already standardize on it.** The code and UI describe it as a two-pass AEAD mode suited to low-power protocols.
- **Use `CTR` only when you can guarantee a unique counter/nonce and add separate integrity protection.** It behaves like a stream cipher and fails badly if a nonce is ever reused.
- **Use `CBC` only for legacy interoperability, with an unpredictable `IV` and Encrypt-then-MAC.** Use independent keys for AES and HMAC. In A128CBC-HS256, the first 16 bytes of a random 32-byte key form the MAC key and the last 16 form the encryption key. The receiver authenticates the associated data, IV, ciphertext and encoded length before decrypting. [RFC 7518 §§5.2.2–5.2.3](https://www.rfc-editor.org/rfc/rfc7518.html#section-5.2.2).
- **Do not use `ECB` for multi-block data.** Repeated plaintext blocks remain repeated in the ciphertext and leak structure.
- **Do NOT treat this as a production crypto library** — it is a teaching demo of mode behavior and failure cases, not hardened code.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-aes-modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)**

The demo lets you encrypt plaintext in `ECB`, `CBC`, `CTR`, `OFB`, `CFB`, `GCM`, and `CCM`, then inspect the resulting key, `IV`/nonce, ciphertext, and authentication data where applicable. It also includes an image upload for the ECB pattern-leakage demo, a manual `IV` input for CBC, a two-message nonce reuse setup for CTR, `AAD` and `Tag Length (bits)` controls for GCM, and step-by-step controls for the padding oracle attack. It demonstrates encryption, tamper detection, and attack behavior rather than a general-purpose decrypt workflow.

The **Same plaintext, all seven modes** comparison runs those seven modes on one input with fresh keys and IVs/nonces, then displays their ciphertext block grids side by side. ECB's repeated blocks expose structure; this visual comparison does not make the other four confidentiality-only modes — CBC, CTR, OFB and CFB — authenticated. Only GCM and CCM include authentication.

## Attack Challenge: write an ECB distinguisher

The tenth tab, **[Attack Challenge](https://systemslibrarian.github.io/crypto-lab-aes-modes/#attack-challenge)**, turns ECB's repeated-block pattern into a student-written program. It implements a real-vs-random-string (IND$-CPA) game: a fresh fair bit and private AES-128 key are sampled for every game, and the program gets either real unpadded ECB ciphertexts or fresh uniform byte strings of the same length. The private challenger is independent of the keys and inputs displayed in the visual mode panels.

Students write `async function attack(oracle)`, query `await oracle.encrypt(message)`, and return `1` for real or `0` for random. Each game permits at most eight queries of 16–128 bytes in multiples of 16. The starter makes a blind guess. The repeated-block solution is an explicit opt-in worked example, with exact one-query success `1 − 2⁻¹²⁹` and signed normalized advantage `1 − 2⁻¹²⁸`.

The shared workspace supports a single stepped game, a preset batch, an optional prediction, post-game transcripts, per-world guess counts, Wilson intervals, and a JSON hand-in. An error, invalid input, timeout, or stop invalidates the whole preset batch; its counts remain diagnostic and no success estimate or interval is issued. Session history records repeated batches with the same exact code and construction so selecting a favorable rerun is visible. These are practice experiments with public worked answers, not a private assessment system.

See the **[worksheet and game contract](docs/attack-challenge.md)** for the probability derivation, the distinction between the two empirical advantage calculations, failure examples, and suggested hand-in questions. This first challenge covers ECB only; the other mode tabs remain visual experiments.

The editor, isolated execution runtime, batch accounting, and presentation come from the canonical root package `crypto-lab-hidden-bit`, pinned to public commit [`f5b595746824a4528d687e3b0a01195f96e2f08b`](https://github.com/systemslibrarian/crypto-lab-hidden-bit/commit/f5b595746824a4528d687e3b0a01195f96e2f08b). This lab owns the AES challenger and its independent tests. See [the shared package contract](https://github.com/systemslibrarian/crypto-lab-hidden-bit/blob/f5b595746824a4528d687e3b0a01195f96e2f08b/docs/shared-package.md) for the supported imports and upgrade process.

## What Can Go Wrong

- **`ECB` pattern leakage:** identical plaintext blocks encrypt to identical ciphertext blocks, so message structure remains visible.
- **CBC padding oracle exposure:** if a system reveals whether `PKCS#7` padding is valid, an attacker can recover the plaintext byte by byte.
- **CBC bit-flipping:** without authentication, modifying one ciphertext block predictably changes bits in the next plaintext block.
- **`CTR` or `GCM` nonce reuse:** reusing the same `(key, nonce)` pair leaks relationships between messages, and in GCM can enable forgery attacks.
- **GCM tag truncation:** a truncated tag is worse than the naive "one guess in `2^t`" bound suggests. NIST SP 800-38D Appendix B states that with GCM "an adversary can choose tags that increase this probability, proportional to the total length of the ciphertext and AAD" — a targeted forgery succeeds with probability approximately `n/2^t`, where `n` counts every 128-bit block in the complete GHASH input: padded AAD, padded ciphertext, and the final block encoding both lengths. Each success leaks information about the GHASH subkey `H`, so later forgeries get easier. That is why 32- and 64-bit tags are confined to SP 800-38D Appendix C with hard caps on message length and invocation count, and why the UI marks 128-bit tags as the recommended choice.

## Real-World Usage

EFAIL (USENIX Security 2018, §§3.2, 5.3.1) exploited CFB malleability where email clients did not enforce integrity. Tervoort’s Zerologon report (2020, CVE-2020-1472) describes Netlogon’s zero-IV CFB8 weakness. This lab demonstrates only those mode properties; it implements neither email exfiltration nor Netlogon.

- **TLS 1.2 / TLS 1.3:** AES-GCM protects application records in mainstream HTTPS deployments.
- **QUIC / HTTP/3:** AES-GCM is one of the standard AEAD choices for packet protection.
- **WPA2/WPA3 (`CCMP`):** Wi-Fi uses AES-CCM to encrypt and authenticate data frames.
- **Bluetooth Low Energy:** BLE uses AES-CCM at the link layer for confidentiality and message authentication.
- **Zigbee / IEEE 802.15.4:** low-power mesh networking standards use the CCM family for authenticated encryption.

## Correctness & Tests

The ordinary CBC, CTR and GCM panels encrypt the text actually in the field.
An empty message produces one padding block in CBC, zero ciphertext bytes in
CTR, and zero ciphertext bytes plus an authentication tag in GCM. Correct
decryption preserves a leading U+FEFF if it was entered as part of the text.

Four NIST ciphertext vectors (CFB128/CFB8 × AES128/AES256) from [AES_CFB.pdf](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CFB.pdf), plus the AES outputs derived by XOR from those vectors, are tested through WebCrypto. `src/cfb.test.ts` independently compares CFB128 with noble and CFB8 with a test-local ECB chain, covers lengths 0–200, error propagation, IV reuse and 2,000 seeded keys for the zero-IV property. `e2e/claims.spec.ts` re-derives the visible chain with AES-CTR and checks the negative fixture and 320px accessibility.

OFB is a confidentiality-only stream mode. Its new tab counts logical AES block evaluations for precomputation and random access, demonstrates IV reuse and exact bit changes, and contrasts its unpadded length with CBC. Random access starts from the IV without cached keystream. The counts exclude the discarded padding block that the WebCrypto CBC wrapper also encrypts, so they are not an implementation-work or timing benchmark (see [WebCrypto AES-CBC encryption](https://www.w3.org/TR/2017/REC-WebCryptoAPI-20170126/#aes-cbc-operations)). The key and IV are exposed only for this teaching demonstration.

- **OFB:** two four-block NIST examples (AES-128 and AES-256), including every intermediate keystream output from [NIST AES_OFB.pdf](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_OFB.pdf), also SP 800-38A F.4.1/F.4.5. Derived 60-byte truncations are labelled as derived. Two direct WebCrypto AES block pins from F.1.1/F.1.5 close the previous noble-only coverage gap. Independent noble ECB checks lengths 0–200. The new `e2e/claims.spec.ts` derives OFB with WebCrypto AES-CTR and checks each displayed result, counter, retirement and the negative claim.

Most modes here delegate to the platform's audited `WebCrypto` (AES-CBC, AES-CTR, AES-GCM). The two hand-rolled pieces — the `CCM` construction (`formatB0` / CBC-MAC / CTR in `src/ccm.ts`) and the `ECB` block loop — are the custom crypto, so they are pinned by unit tests:

- **CCM** is checked against four of the `AES-128` known-answer vectors from **RFC 3610 §8** (Packet Vectors #1–#4, encrypt *and* decrypt), plus an independent Node/OpenSSL control at the 65,535-byte boundary and rejection of oversized plaintext/ciphertext, invalid nonce/tag sizes, and UTF-8 byte-length overflow. Also includes forgery-rejection tests (flipped ciphertext bit, flipped tag bit, modified `AAD`, wrong nonce) and round-trips across several lengths and tag sizes. The `AAD` length prefix now implements the full RFC 3610 §2.2 encoding (the 2-byte, `0xFFFE`+4-byte, and `0xFFFF`+8-byte forms), not just the `<2^16` case.
- **ECB** pins the raw AES block permutation to the **FIPS 197 (2001) Appendix C.1** AES-128 vector and the four **NIST SP 800-38A Appendix F.1.1** ECB-AES128 vectors, and tests that the duplicate-block detector (the ECB pattern-leak exhibit) actually flags — and never fabricates — repeated blocks.

```bash
npm test        # vitest unit + known-answer tests (crypto)
npm run test:a11y  # Playwright functional-exhibit + WCAG A/AA gate
npm run test:mutations:attack  # independent Attack Challenge checker faults
```

The Attack Challenge's actual adapter is compared with independent Node AES-ECB for every allowed block count, and with an exact AES known-answer vector in the browser. Deterministic fixtures cover all four bit/guess pairs, fresh keys and bits, fresh random responses, equal cryptographic work in both worlds, invalid inputs, the query cap, copied transcripts, and the correct and inverted attacks. Browser checks also exercise selective abstention, session history, JSON export, tab links, and keyboard navigation. The accessibility walk drives the editor, worked answer, transcripts, completed and repeated batches, retired results, invalid inputs, and stopped execution at desktop and phone width.

The required mutation gate changes the actual challenger, including its scorer, key lifecycle, random branch, query bounds, byte validation, and sticky failure state. Each mutation must build, fail its own named assertion, restore the exact original source, and pass that assertion again. Build failures and test timeouts do not count as killed mutations. Evidence is written to `test-results/attack-challenger-mutations.json` and uploaded by the ordinary gated Pages workflow.

The padding oracle is tested with short, full-block, and multi-block messages in
Chromium, Firefox, and WebKit. It rejects a decrypt response that removes zero
padding bytes (observed in WebKit for a trailing `0x00`) and stops with an error
if no byte can be recovered, rather than displaying fabricated plaintext.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-aes-modes
cd crypto-lab-aes-modes
npm ci
npm run dev
```

## Related Demos

- [crypto-lab-shadow-vault](https://systemslibrarian.github.io/crypto-lab-shadow-vault/) — ChaCha20-Poly1305 AEAD as an AES-GCM alternative.
- [crypto-lab-iron-letter](https://systemslibrarian.github.io/crypto-lab-iron-letter/) — hybrid public-key encryption wrapping AES-256-GCM.
- [crypto-lab-iron-serpent](https://systemslibrarian.github.io/crypto-lab-iron-serpent/) — the Serpent block cipher, an AES finalist.
- [crypto-lab-ascon](https://systemslibrarian.github.io/crypto-lab-ascon/) — lightweight AEAD for constrained devices.
- [crypto-lab-padding-oracle](https://systemslibrarian.github.io/crypto-lab-padding-oracle/) — the CBC padding oracle attack in depth.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*


## CCM input limits and publishing

The CCM panel uses a 13-byte nonce. RFC 3610 therefore permits at most
65,535 plaintext bytes, measured after UTF-8 encoding. Oversized inputs produce
an explanatory error and clear any earlier record; they cannot wrap the length
field or leave a previous ciphertext available as the new result. The same
bound applies when decrypting ciphertext, excluding its authentication tag.

`npm run deploy` requests the existing `pages.yml` workflow at `main`, retaining
unit tests, the production build, and all three browser engines before publishing.
A successful request is not a successful deployment; check the run and the public
application separately. Rejected requests keep their failing exit status.

## Wider-block proposal

The live demo now distinguishes the [1 June 2026 wGCM consultation](https://csrc.nist.gov/pubs/sp/800/38/d/r1/2prd) from finalized GCM and AES key-size selection. It does not implement wGCM.
