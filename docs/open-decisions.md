# Open decisions — AES Modes

The accuracy pass is blocked on one decision for the owner. It is recorded
here, not resolved. Source of the blocker: `tools/challenge-manifest.json` in
the crypto-lab hub repo (`accuracy.blocker` for `aes-modes`).

## 1. GCM forbidden attack with identical captures

**Behavior.** The forbidden-attack panel encrypts two one-block messages under a
reused nonce and recovers the GHASH subkey from
`T1 ⊕ T2 = (C1 ⊕ C2) · H²`. When the two captured ciphertexts are equal,
`C1 ⊕ C2 = 0` and there is no inverse, so `recoverH` correctly returns `null`.
The caller then substitutes `H = 0`. The resulting forgery fails, and the panel
says: "Unexpected — the nonce was reused, so the attack should have succeeded."

This happens whenever the two plaintext fields agree in their first 16 bytes,
because each field is cut to one block. A student who types the same message
twice, or two messages that differ only after the 16th character, triggers
it.

**Where.**
- `src/forbidden.ts:126`: `recoverH` returns `null` when `C1 ⊕ C2 = 0` (correct).
- `src/forbidden.ts:210`: `recoverH(...) ?? new Uint8Array(BLOCK)` substitutes H = 0.
- `src/forbidden.ts:289–291`: the rejection message calls the failure "Unexpected".
- `src/forbidden.ts:152–157` (`toBlock`): truncation to 16 bytes.
- `src/forbidden.test.ts:99`: pins the `null` return.

**Options.**

A. **Report insufficient information (the blocker's proposal).** When
`recoverH` returns `null`, skip the S recovery and the forgery. Show that the
captures are identical, so `C1 ⊕ C2 = 0` and the equation says nothing about H.
Point out that the attacker needs two different messages under the
repeated nonce.
*For students:* the panel tells the truth in this case, and it teaches why
the attack needs distinct messages. Valid attacks, the control run and all
vectors are unchanged.

B. **Prevent the case in the input.** Refuse to run, or disable the button,
while the two 16-byte blocks are equal, with an inline note that explains why.
*For students:* the misleading result can't happen. The "why" is shown up
front, not as a result.

C. **Leave the code; change only the wording.** Keep H = 0, but replace
"Unexpected" with an explanation of the degenerate case.
*For students:* the message becomes accurate, but meaningless
"Recovered H = 00…00" and "Recovered S" rows are still displayed.

**Recommendation.** A. It is the smallest change that makes every displayed
value true, and it teaches the condition the attack needs. B can be added on
top of it. C still shows fabricated values.
