# crypto-lab-aes-modes

## What It Is

CFB-128 and CFB-8 extend the stream-mode comparison with ciphertext feedback, error propagation, segment resynchronisation, IV-reuse leakage and a known-block rewrite. These are confidentiality-only modes.

This project is an interactive demo of `AES-128` and `AES-256` used with `ECB`, `CBC`, `CTR`, `OFB`, `CFB`, `GCM`, and `CCM`, along with a live CBC padding oracle attack. AES is a **symmetric** block cipher, and the mode determines whether you get confidentiality only (`ECB`, `CBC`, `CTR`, `OFB`, `CFB`) or authenticated encryption (`GCM`, `CCM`). These modes solve the practical problem of encrypting messages longer than one block while handling IVs/nonces and, in the AEAD cases, integrity for ciphertext and `AAD`. The demo is educational: it shows real behavior and failure cases, but it is not a new cryptographic protocol.

A **GF(2¹²⁸)** tab opens up GHASH's field arithmetic: GCM's bit-reflected convention (bit 0 is the most significant bit of byte 0 and the coefficient of x⁰, with R = `E1 00…00`), the same product computed in GCM order and in ordinary polynomial order, SP 800-38D Algorithm 1 stepped bit by bit, Karatsuba with three 64×64 (or nine 32×32) carry-less products instead of four (or sixteen), and the Gueron–Kounavis shift-and-XOR reduction of the 255-bit product, shown fold by fold in ordinary order and again on GCM-order data after a one-bit shift. All four multipliers, including the one the forbidden attack uses, must agree, and each one drives a GHASH whose tag is compared with WebCrypto's AES-GCM.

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

**NIST revision proposal (9 December 2026).** The published [SP 800-38A §6.1](https://doi.org/10.6028/NIST.SP.800-38A) is the source for the existing ECB example. NIST’s [initial public draft of Revision 1](https://csrc.nist.gov/News/2026/nist-releases-sp-800-38ar1-ipd-for-comments) proposes removing approval of ECB as a confidentiality mode while retaining uses of the forward block cipher that other NIST standards or guidance specifically permit. That draft is not final. CBC, CFB, OFB and CTR alone do not authenticate data; use an authenticated mode such as GCM or CCM when the application needs confidentiality and integrity.

## Challenge: write an ECB distinguisher

The eleventh tab, **[Challenge](https://systemslibrarian.github.io/crypto-lab-aes-modes/#challenge)**, turns ECB's repeated-block pattern into a student-written program. It implements a real-vs-random-string (IND$-CPA) game: a fresh fair bit and private AES-128 key are sampled for every game, and the program gets either real unpadded ECB ciphertexts or fresh uniform byte strings of the same length. The private challenger is independent of the keys and inputs displayed in the visual mode panels.

Python is selected by default: students write `def adversary(oracle) -> int:`, call `oracle.encrypt(message)`, and return `1` for real or `0` for random. This reference lab retains its permitted JavaScript toggle for the original `async function attack(oracle)` form. Each game permits at most eight queries of 16–128 bytes in multiples of 16. The starter contains no attack logic. The repeated-block solution is an explicit opt-in worked example, with exact one-query success `1 − 2⁻¹²⁹` and signed normalized advantage `1 − 2⁻¹²⁸`.

The shared workspace supports a single stepped game, a preset batch, an optional prediction, post-game transcripts, per-world guess counts, Wilson intervals, and a JSON hand-in. An error, invalid input, timeout, or stop invalidates the whole preset batch; its counts remain diagnostic and no success estimate or interval is issued. Session history records repeated batches with the same exact code and construction so selecting a favorable rerun is visible. These are practice experiments with public worked answers, not a private assessment system.

See the **[worksheet and game contract](docs/attack-challenge.md)** for the probability derivation, the distinction between the two empirical advantage calculations, failure examples, and suggested hand-in questions. Download `aes-modes-python-kit.zip` from the panel to run the same game with `cryptography` on your own computer: its program gets an oracle with `encrypt` and nothing else, and it refuses the same messages and answers as the page. Its own tests run with `cd python && python -m unittest discover -s tests`; the Pages workflow does not run them. A “Share my solution” link (`#share=…`) opens the Challenge tab with the shared program. This first Challenge covers ECB only; the other mode tabs remain visual experiments.

The editor, isolated execution runtime, batch accounting, reading notes, and presentation come from shared release `2026.12.29.1` in the canonical root package `crypto-lab-hidden-bit`, pinned to public commit [`095510c3304e124b615f1a908b40274aa55b1581`](https://github.com/systemslibrarian/crypto-lab-hidden-bit/commit/095510c3304e124b615f1a908b40274aa55b1581). Pyodide is pinned to `314.0.8`, copied into this lab's build, and loaded only on first Python Run. This lab owns the AES challenger and its independent tests. See [the shared package contract](https://github.com/systemslibrarian/crypto-lab-hidden-bit/blob/095510c3304e124b615f1a908b40274aa55b1581/docs/shared-package.md) for the supported imports and upgrade process.

### Shared runner updates require review

The full Git commit is a reviewed dependency pin. As checked on 7 December 2026, Dependabot's [npm/Yarn Git updater](https://github.com/dependabot/dependabot-core/blob/main/npm_and_yarn/lib/dependabot/npm_and_yarn/update_checker.rb) supports Git dependencies but keeps the current SHA for a pinned non-version ref; its [Git commit checker](https://github.com/dependabot/dependabot-core/blob/main/common/lib/dependabot/git_commit_checker.rb) recognizes commit pins. That current implementation behavior is separate from this repository's policy: updates to the shared execution and scoring package always require deliberate review.

`.github/dependabot.yml` explicitly ignores **all updates** to `crypto-lab-hidden-bit`, without a version range or update-type restriction. GitHub's [configuration guidance](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/manage-your-dependency-security/controlling-dependencies-updated#ignoring-specific-versions-or-ranges-of-versions) documents this form. Excluding a dependency from a group alone would still allow individual update PRs. The auto-merge workflow additionally compares the shared runner's manifest and lockfile pin data between the PR base and head, so an existing or grouped PR that changes it is left for manual review.

For an intentional upgrade:

1. Review the shared runtime, scoring, and presentation changes and select a tested public **40-character commit SHA**. Do not replace it with a branch or floating tag.
2. Install that exact root-package revision and update the lockfile. Confirm the manifest, root lock dependency, and installed package's `resolved` URL all retain the full HTTPS Git URL and the same SHA; retain the integrity value computed by npm.
3. Run `npm ci`, `npm test`, `npm run build`, `npm run test:a11y`, and `npm run test:mutations:attack`. Inspect the resulting changes and mutation evidence.
4. Release through the ordinary gated Pages workflow, then verify the deployed challenge and asset hashes. A green automatic dependency PR alone does not authorize a new runner pin.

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

## Primary Sources

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **ECB.** National Institute of Standards and Technology (US), “Advanced Encryption Standard (AES),” FIPS 197, updated 2023. [doi:10.6028/nist.fips.197-upd1](https://doi.org/10.6028/nist.fips.197-upd1). ECB: The AES standard defines the fixed 128-bit block transformation used here.
- **ECB, CBC, CTR, OFB, CFB, Challenge.** M. J. Dworkin, “Recommendation for Block Cipher Modes of Operation: Methods and Techniques,” NIST Special Publication 800-38A, 2001. [doi:10.6028/nist.sp.800-38a](https://doi.org/10.6028/nist.sp.800-38a). ECB: Section 6.1 defines ECB and the equal-plaintext-block relation the exhibit reveals. CBC: Section 6.2 and Appendices C–D specify CBC’s unpredictable-IV condition and error propagation. CTR: Appendix B explains why complete counter blocks must be unique and how reuse repeats keystream. OFB: Section 6.4 traces the feedback chain and requires a unique IV for each execution under a key. CFB: Section 6.3 and Appendix D connect the feedback segment size with error propagation. Challenge: The ECB definition supplies the deterministic repeated-block event used by the distinguisher.
- **CBC, Padding oracle.** Mihir Bellare and Chanathip Namprempre, “Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm,” Journal of Cryptology 21(4), 2008, pp. 469–491. [doi:10.1007/s00145-008-9026-x](https://doi.org/10.1007/s00145-008-9026-x). CBC: Section 4.3 states the assumptions behind independent-key Encrypt-then-MAC over the complete encryption output. Padding oracle: The Encrypt-then-MAC result explains why verification must precede decryption and padding handling.
- **GCM.** David A. McGrew and John Viega, “The Security and Performance of the Galois/Counter Mode (GCM) of Operation,” Progress in Cryptology — INDOCRYPT 2004, 2004, pp. 343–355. [doi:10.1007/978-3-540-30556-9_27](https://doi.org/10.1007/978-3-540-30556-9_27). GCM: Analyses the security and performance of Galois/Counter Mode, which this panel runs as CTR encryption with GHASH authentication.
- **GCM, GCM forbidden attack, GF(2^128).** M. J. Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST Special Publication 800-38D, 2007. [doi:10.6028/nist.sp.800-38d](https://doi.org/10.6028/nist.sp.800-38d). GCM: Sections 7–8 and Appendices A–B define the full GHASH input, nonce requirements and finite authentication assurance. GCM forbidden attack: Appendix A explains that repeating an IV under one key will likely reveal the hash subkey H, after which an adversary can compute a valid tag for any substitute ciphertext and so control the decrypted plaintext. GF(2^128): Section 6.3 defines the block product with Algorithm 1, the constant R = 11100001 || 0^120 and the bit order in which the first bit is the coefficient of x^0.
- **GF(2^128).** Shay Gueron and Michael E. Kounavis, “Efficient implementation of the Galois Counter Mode using a carry-less multiplier and a fast reduction algorithm,” Information Processing Letters 110(14–15), 2010, pp. 549–553. [doi:10.1016/j.ipl.2010.04.011](https://doi.org/10.1016/j.ipl.2010.04.011). GF(2^128): Computes GHASH products with a carry-less multiplier and reduces them with shifts and XORs; the two folds shown follow the same authors’ Intel white paper 323640-002 (Algorithms 4 and 5); the journal text itself was not read for this panel.
- **GCM forbidden attack.** Hanno Böck, Aaron Zauner, Sean Devlin, Juraj Somorovsky and Philipp Jovanovic, “Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS,” 10th USENIX Workshop on Offensive Technologies (WOOT 16), 2016. [Official source (no DOI)](https://www.usenix.org/conference/woot16/workshop-program/presentation/bock). GCM forbidden attack: Section 3 derives the repeated-mask polynomial and explains why general captures may leave several candidates for H.
- **CCM.** M. J. Dworkin, “Recommendation for Block Cipher Modes of Operation: The CCM Mode for Authentication and Confidentiality,” NIST Special Publication 800-38C, 2004, errata update 2007. [doi:10.6028/nist.sp.800-38c](https://doi.org/10.6028/nist.sp.800-38c). CCM: Appendix A ties nonce length to the payload limit and defines the associated-data length encodings.
- **CCM, GCM forbidden attack.** Mathy Vanhoef and Frank Piessens, “Key Reinstallation Attacks: Forcing Nonce Reuse in WPA2,” Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security, 2017, pp. 1313–1328. [doi:10.1145/3133956.3134027](https://doi.org/10.1145/3133956.3134027). CCM: Tricks Wi-Fi devices into reinstalling a key, which resets its packet nonce; against AES-CCMP the attacker can then replay and decrypt, but not forge, packets. GCM forbidden attack: Against GCMP the same forced nonce reuse also lets packets be forged.
- **Padding oracle.** Serge Vaudenay, “Security Flaws Induced by CBC Padding — Applications to SSL, IPSEC, WTLS...,” Advances in Cryptology — EUROCRYPT 2002, 2002, pp. 534–545. [doi:10.1007/3-540-46035-7_35](https://doi.org/10.1007/3-540-46035-7_35). Padding oracle: Shows security flaws induced by CBC padding, with applications to SSL, IPsec and WTLS; the Oracle tab attacks the same CBC padding, one byte at a time.
- **Padding oracle.** John Black and Hector Urtubia, “Side-Channel Attacks on Symmetric Encryption Schemes: The Case for Authenticated Encryption,” 11th USENIX Security Symposium, 2002, pp. 327–338. [Official source (no DOI)](https://www.usenix.org/conference/11th-usenix-security-symposium/side-channel-attacks-symmetric-encryption-schemes-case). Padding oracle: Section 3 gives the CBC padding-validity attack and its query-cost improvement.
- **Padding oracle.** Nadhem J. AlFardan and Kenneth G. Paterson, “Lucky Thirteen: Breaking the TLS and DTLS Record Protocols,” 2013 IEEE Symposium on Security and Privacy, 2013, pp. 526–540. [doi:10.1109/sp.2013.42](https://doi.org/10.1109/sp.2013.42). Padding oracle: Recovers plaintext from TLS and DTLS records by a timing analysis of decryption processing, tested against implementations including OpenSSL: the Lucky 13 incident the CBC and Oracle panels name.
- **CBC, Challenge.** M. Bellare, A. Desai, E. Jokipii and P. Rogaway, “A Concrete Security Treatment of Symmetric Encryption,” Proceedings 38th Annual Symposium on Foundations of Computer Science, 1997, pp. 394–403. [doi:10.1109/SFCS.1997.646128](https://doi.org/10.1109/SFCS.1997.646128). CBC: Section 4.3 shows why a predictable next CBC IV enables chosen-plaintext compensation. Challenge: The paper’s real-or-random definition provides a framework to compare with this lab’s separately defined uniform-ciphertext world.
- **Secondary explanation.** CEO Economy (10 December 2026). [AES and SHA-2, the other half of encryption](https://ceoeconomy.com/article/aes-sha-symmetric-encryption-hashing-explained-quantum-grover). The standard and original research above support the technical claims.

<!-- END GENERATED FURTHER READING -->

The list lives in `src/reading.json`; `npm run reading:write` writes it here and
into the page, and `docs/doi-verification.json` holds one bibliographic record per DOI.

## Correctness & Tests

The ordinary CBC, CTR and GCM panels encrypt the text actually in the field.
An empty message produces one padding block in CBC, zero ciphertext bytes in
CTR, and zero ciphertext bytes plus an authentication tag in GCM. Correct
decryption preserves a leading U+FEFF if it was entered as part of the text.

Four NIST ciphertext vectors (CFB128/CFB8 × AES128/AES256) from [AES_CFB.pdf](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CFB.pdf), plus the AES outputs derived by XOR from those vectors, are tested through WebCrypto. `src/cfb.test.ts` independently compares CFB128 with noble and CFB8 with a test-local ECB chain, covers lengths 0–200, error propagation, IV reuse and 2,000 seeded keys for the zero-IV property. `e2e/claims.spec.ts` re-derives the visible chain with AES-CTR and checks the negative fixture and 320px accessibility.

OFB is a confidentiality-only stream mode. Its new tab counts logical AES block evaluations for precomputation and random access, demonstrates IV reuse and exact bit changes, and contrasts its unpadded length with CBC. Random access starts from the IV without cached keystream. The counts exclude the discarded padding block that the WebCrypto CBC wrapper also encrypts, so they are not an implementation-work or timing benchmark (see [WebCrypto AES-CBC encryption](https://www.w3.org/TR/2017/REC-WebCryptoAPI-20170126/#aes-cbc-operations)). The key and IV are exposed only for this teaching demonstration.

- **OFB:** two four-block NIST examples (AES-128 and AES-256), including every intermediate keystream output from [NIST AES_OFB.pdf](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_OFB.pdf), also SP 800-38A F.4.1/F.4.5. Derived 60-byte truncations are labelled as derived. Two direct WebCrypto AES block pins from F.1.1/F.1.5 close the previous noble-only coverage gap. Independent noble ECB checks lengths 0–200. The new `e2e/claims.spec.ts` derives OFB with WebCrypto AES-CTR and checks each displayed result, counter, retirement and the negative claim.

GF(2¹²⁸) arithmetic (`src/gf128.ts`, teaching code: BigInt, data-dependent branches, not constant-time) is pinned to values printed in McGrew and Viega's GCM specification, Appendix B: Test Case 2's X₁ = C₁·H and GHASH, Test Case 3's X₁–X₄ and GHASH over five blocks, and Test Case 4's six X values with AAD and a partial block. Every multiplier (Algorithm 1, Karatsuba at one and two levels with Algorithm 4, reflected Karatsuba with Algorithm 5, and the forbidden attack's `gfmul`) is checked against them, against each other on 400 seeded random pairs and on edge elements, and through Test Case 3's full tag under WebCrypto AES-GCM. Karatsuba and reduction intermediates that no source prints were derived by `scripts/gf128-independent.py`, which shares no code with `src/`, and are labelled as derived. `e2e/claims.spec.ts` re-derives every displayed intermediate with its own polynomial arithmetic and the Test Case 3 tag with `node:crypto`. The negative claim is scoped to one mistake: a multiplier that reads blocks in plain big-endian bit order passes commutativity, associativity, distributivity and a·1 = a (with 1 written 00…01) on random inputs, yet its GHASH misses Test Cases 2 and 3 and its tags differ from WebCrypto's; the same naive identity check rejects the correct GCM multiplier, whose 1 is 80…00. `node scripts/check-gf128-mutations.mjs` applies 15 mechanism mutations (evidence in `mutation-evidence-gf128.json`); see `docs/decisions-gf128.md`.

Most modes here delegate to the platform's audited `WebCrypto` (AES-CBC, AES-CTR, AES-GCM). The hand-rolled pieces are the custom crypto: the `CCM` construction (`formatB0` / CBC-MAC / CTR in `src/ccm.ts`, over `@noble/ciphers` single-block AES), the `ECB` block loop, and the `OFB` and `CFB` feedback loops (both over one-block WebCrypto AES; their vectors are listed above). CCM and ECB are pinned by these unit tests:

- **CCM** is checked against four of the `AES-128` known-answer vectors from **RFC 3610 §8** (Packet Vectors #1–#4, encrypt *and* decrypt), plus an independent Node/OpenSSL control at the 65,535-byte boundary and rejection of oversized plaintext/ciphertext, invalid nonce/tag sizes, and UTF-8 byte-length overflow. Also includes forgery-rejection tests (flipped ciphertext bit, flipped tag bit, modified `AAD`, wrong nonce) and round-trips across several lengths and tag sizes. The `AAD` length prefix now implements the full RFC 3610 §2.2 encoding (the 2-byte, `0xFFFE`+4-byte, and `0xFFFF`+8-byte forms), not just the `<2^16` case.
- **ECB** pins the raw AES block permutation to the **FIPS 197 (2001) Appendix C.1** AES-128 vector and the four **NIST SP 800-38A Appendix F.1.1** ECB-AES128 vectors, and tests that the duplicate-block detector (the ECB pattern-leak exhibit) actually flags — and never fabricates — repeated blocks.

```bash
npm test        # vitest unit + known-answer tests (crypto)
npm run test:a11y  # Playwright functional-exhibit + WCAG A/AA gate
npm run test:mutations:attack  # independent Challenge checker faults
```

The Challenge's actual adapter is compared with independent Node AES-ECB for every allowed block count, with exact AES known-answer vectors in the browser, and independently through the native Python `cryptography` oracle. Deterministic fixtures cover all four bit/guess pairs, fresh keys and bits, fresh random responses, equal cryptographic work in both worlds, invalid inputs, the query cap, copied transcripts, the correct and inverted attacks, and a control that sends two different blocks and wins only the random-world games. Browser checks also exercise selective abstention, caught Python refusals, session history, JSON export, tab links, share links, and keyboard navigation. The accessibility walk drives the editor, worked answer, transcripts, completed and repeated batches, retired results, invalid inputs, and stopped execution at desktop and phone width.

The required mutation gate changes the actual challenger, including its scorer, key lifecycle, random branch, query bounds, message-length bounds, byte validation, guess parsing, pending queries, one score per game, and sticky failure state. Each mutation must build, fail its own named assertion, restore the exact original source, and pass that assertion again. Build failures and test timeouts do not count as killed mutations. Evidence is written to `test-results/attack-challenger-mutations.json` and uploaded by the ordinary gated Pages workflow.

The null control injects fresh uniform output at the AES primitive only in tests, while exercising the actual game code. One oracle-only probing program runs in both worlds and compares response constructors and types, lengths, buffer lengths, offsets, and own keys. It also compares the exact error class and message for each invalid input and the ninth query, including subsequent sticky refusals. Two challenger mutations deliberately expose a plain array only in the random world or a world-dependent validation error; their named tests must detect those representation leaks. These checks establish the tested observable contract, not a browser timing-security claim.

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

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Padding Oracle](https://systemslibrarian.github.io/crypto-lab-padding-oracle/)
- [Shadow Vault](https://systemslibrarian.github.io/crypto-lab-shadow-vault/)
- [Ascon](https://systemslibrarian.github.io/crypto-lab-ascon/)
- [Iron Letter](https://systemslibrarian.github.io/crypto-lab-iron-letter/)
- [Iron Serpent](https://systemslibrarian.github.io/crypto-lab-iron-serpent/)

<!-- END GENERATED RELATED DEMOS -->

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
