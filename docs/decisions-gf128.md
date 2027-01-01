# Decisions — GF(2¹²⁸) Karatsuba and reduction tab

**2027-01-01. Extension to the live lab; no new repository.** Roadmap row:
"AES Modes | GF(2^128) Karatsuba multiplication and reduction (also takes the
Finite-Field Algorithms cluster, 78 papers) | replaces Field Arithmetic Bench
(121 papers)." That row is the brief; this file records what was built against it
and why.

## Baseline before any change (commit 4487faa)

All green before this work. Chromium only locally (Firefox and WebKit are not
installed in this container; CI runs all three engines).

| Suite | Baseline |
|---|---|
| Vitest | 11 files, 119 tests |
| Node publication tests (`tests/*.node.mjs`) | 8 |
| Python kit, `python3` 3.13 and 3.14 | 24 and 24 (3.14 needed `cryptography` installed into a scratch venv first) |
| Playwright, Chromium, `--workers=1` | 75 passed |
| `check-attack-mutations.mjs` (CI gate) | 20/20 killed |
| `check-ofb-mutations.mjs` | 6/6 killed |
| `check-cfb-mutations.mjs` | 15/15 killed |
| `reading:check`, `tsc`, build, runner pin | pass |

The lab has no size budget, so nothing here needed lazy loading.

Local runs used port 4788 through an untracked `playwright.local-4788.config.ts`
(listed in `.git/info/exclude`); mutation runs used a scratch worktree whose config
was rewritten to Chromium on 4788. `playwright.config.ts` (port 4360, three
engines) is unchanged for CI.

## Placement

A new tab, **07 GF(2¹²⁸)**, directly after GCM, because it is GCM's arithmetic.
CCM, Compare, Oracle and Challenge move to 08–11. The Challenge is now the
eleventh tab; `e2e/attack-challenge.spec.ts`, `e2e/gate.ts` and the README say so.
The existing GCM panel and forbidden attack are untouched; the new tab imports the
forbidden attack's `gfmul` only to compare against it.

## What is computed

- `src/gf128.ts` — pure arithmetic on BigInt: SP 800-38D Algorithm 1 with a step
  trace; carry-less multiply; recursive Karatsuba with operation counters and the
  four-product split it is compared with; Gueron–Kounavis Algorithm 4 (ordinary
  order) and Algorithm 5 (GCM order, after a one-bit left shift); GHASH over any
  multiplier; the deliberately wrong plain-order multiplier; the naive property
  checks.
- `src/gf128Panel.ts` — the tab. Every displayed number is computed from the
  inputs. Published values are only compared against.

**XOR counting.** A Karatsuba level on n bits counts two n/2-bit operand sums, two
n-bit XORs for the middle term and one n-bit XOR to place it: 5 XORs, 4n bits
(512 at n = 128). The four-product split counts one n-bit cross-term sum and one
placement: 2 XORs, 2n bits. Joining c·xⁿ and d is placement, not an XOR, because
they occupy disjoint halves. The counts are operations in this code's formula, not
cycles.

## KAT sources

- **Published:** McGrew and Viega, *The Galois/Counter Mode of Operation (GCM)*,
  the specification submitted to NIST, Appendix B: Test Case 2 (H, C₁, X₁ = C₁·H,
  GHASH), Test Case 3 (X₁–X₄ and GHASH over four ciphertext blocks plus the length
  block, E(K, Y₀) and T) and Test Case 4 (X₁–X₆ and GHASH with AAD and a partial
  final block). Read from the owner's Master Catalog copy, **CL18649**. The NIST
  page that once hosted it no longer links it, and an archived copy could not be
  fetched through the proxy, so the page cites the document by name and catalog ID
  without a link.
- **SP 800-38D §6.3** (CL11469) for Algorithm 1 and R = 11100001 || 0¹²⁰.
- **Derived, labelled as derived:** the Karatsuba words c, d, e, middle and the
  255-bit product, the Algorithm 4 words A–H, and the Algorithm 5 carry-less product,
  shifted product and D for Test Case 2. No source prints them. They come from
  `scripts/gf128-independent.py`, which does polynomial arithmetic by long division
  on Python integers, was written from the specification and the white paper, and
  shares no code with `src/`. It asserts the published Test Case 2 and 3 values
  before printing anything.
- **WebCrypto** supplies the independent end-to-end check: H = AES_K(0), E(K, Y₀)
  and the AES-GCM tag for Test Case 3, in the unit test (Node WebCrypto), in the page,
  and in `e2e/claims.spec.ts` via `node:crypto`.

## Sources and what was read

- **Gueron and Kounavis, Information Processing Letters 110(14–15), 2010,
  pp. 549–553, doi:10.1016/j.ipl.2010.04.011.** DOI verified in OpenAlex and
  cross-checked in Crossref on 2027-01-01 (title, authors, volume, issue, pages).
  A Drive search by the paper's title found no copy; a search by ePrint number does
  not apply (it is a journal paper). The journal text is paywalled and was **not
  read**. The reduction steps follow the same authors' freely available Intel white
  paper 323640-002, rev. 2.02 (April 2014), Algorithms 4 and 5, as the page and the
  reading note say. Its worked example is a byte-reflection illustration, not a
  GF(2¹²⁸) product, so it gave no values to copy.
- **Karatsuba–Ofman (1962)** is not in the library and was not cited. The page
  names the trick "Karatsuba and Ofman's trick" without a reference.
- The McGrew–Viega INDOCRYPT 2004 entry already in Further reading is the security
  and performance paper, not the specification with test vectors; its full version
  (EP2004-0193) has no test cases, so its reading note is unchanged.
- SP 800-38D's Further reading entry gained a `GF(2^128)` note for §6.3.

## The negative claim, and that it was checked before use

The brief proposed: a multiplier ignoring GCM's bit reflection passes naive property
checks yet produces wrong GHASH tags. Verified first in Python, then in Vitest and
in the browser:

- The plain-order multiplier (big-endian integer, most significant bit = x¹²⁷, the
  same Karatsuba and Algorithm 4) passes commutativity, associativity,
  distributivity over XOR and a·1 = a with 1 = 00…01, on random triples. It is the
  correct field in a different representation — an isomorphic copy under 128-bit
  reversal — so no algebraic identity can tell it apart.
- Its GHASH is `74ad5b05…` for Test Case 2 (published `f38cbb1a…`) and `bb6731cc…`
  for Test Case 3 (published `7f1b32b8…`); its Test Case 3 tag differs from
  WebCrypto's.
- The same naive a·1 = a check **fails** the correct GCM multiplier, because in
  GCM order 00…01 is x¹²⁷. So the naive suite accepts the wrong multiplier and
  rejects the right one. The page says this.

Scope on the page: one specific mistake, with correct Karatsuba and reduction.

## Mutations

`scripts/check-gf128-mutations.mjs`, same protocol as the CFB runner: committed
clean baseline, each mutant must build, move the bundle hash, fail its named test
with an assertion, restore the exact bundle, and pass again. Evidence:
`mutation-evidence-gf128.json`. Fifteen cases: Karatsuba middle term without c ⊕ d;
four products counted (unit and browser); fold 1 dropped; fold 2 shifting by 8
(unit and browser); reflected product not shifted; R in plain bit order; the GHASH
length block in bytes; the plain-order multiplier secretly reflecting; the naive
identity using GCM's 1; a calm negative verdict; the limitation text removed; the
stepper showing Z as V; malformed input accepted.

The first full run stopped at case 1 with "no assertion kill", and the log showed
why: `vitest -t` reads a title as a regular expression, so "(Test Case 2)" matched
no test, all 26 were skipped, and the baseline "passed" with exit 0. The runner
now escapes titles for both `vitest -t` and `playwright --grep`, and refuses a
baseline or restored run that counts no passing test. The second full run killed
15 of 15. The OFB and CFB runners' titles contain no regex metacharacters, so they
were not affected, and they were left unchanged.

Like the OFB and CFB runners, it is not wired into `pages.yml`; only the Challenge
runner is a CI gate. Its unit and browser owners run in CI as ordinary tests.

## Left as found

- Stale comments in `e2e/gate.ts`, `e2e/a11y.spec.ts` and `e2e/contrast.ts` still
  say "seven" tab panels; they predated this work (there were ten) and were left.
- The hero subtitle still lists only ECB · CBC · CTR · GCM · CCM.

## Final run (commit with this file)

| Suite | Baseline | Final |
|---|---|---|
| Vitest | 119 | 145 (+26 in `src/gf128.test.ts`) |
| Node publication tests | 8 | 8 |
| Python kit, 3.13 / 3.14 | 24 / 24 | 24 / 24 (unchanged) |
| Playwright, Chromium, `--workers=1` | 75 | 83 (+8 GF128 claims; the a11y walk also scans 8 new GF states per width) |
| Challenge mutations (CI gate) | 20/20 | 20/20 |
| OFB mutations | 6/6 | 6/6 |
| CFB mutations | 15/15 | 15/15 |
| GF(2¹²⁸) mutations | — | 15/15 |
| `reading:check`, `tsc`, build, runner pin | pass | pass |
