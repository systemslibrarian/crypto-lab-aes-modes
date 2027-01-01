/**
 * gf128.ts — GHASH's field, GF(2^128) mod x^128 + x^7 + x^2 + x + 1, computed
 * three ways so the arithmetic can be inspected:
 *
 *   1. SP 800-38D Algorithm 1: the bit-serial right-shift multiplier on GCM's
 *      bit-reflected blocks, with R = 11100001 || 0^120.
 *   2. Karatsuba on the ordinary polynomial (after reflecting the bits), then
 *      Gueron–Kounavis reduction of the 255-bit product (Intel white paper
 *      323640-002, Algorithm 4).
 *   3. Karatsuba on the blocks exactly as loaded (still reflected), a one-bit
 *      left shift, then the reflected reduction (the same paper's Algorithm 5).
 *
 * The lab's existing GHASH multiplier (`gfmul` in forbidden.ts) is a fourth,
 * independent implementation; the panel checks that all four agree.
 *
 * GCM's convention: bit 0 of a block is the most significant bit of byte 0,
 * and it is the coefficient of x^0. So the block 80 00 … 00 is the field's 1,
 * and 00 … 01 is x^127. Read the block as an ordinary big-endian integer and
 * its bits run backwards relative to the polynomial.
 */

export type Block = Uint8Array;

const M64 = (1n << 64n) - 1n;
const M128 = (1n << 128n) - 1n;
/** SP 800-38D §6.3: R = 11100001 || 0^120, i.e. 1 + x + x^2 + x^7 written in GCM's bit order. */
export const R = 0xe1n << 120n;

export const hex128 = (v: bigint): string => v.toString(16).padStart(32, '0');
export const hex64 = (v: bigint): string => v.toString(16).padStart(16, '0');
export const hex256 = (v: bigint): string => v.toString(16).padStart(64, '0');

export function parseBlock(text: string): Block {
  const h = text.trim().toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(h)) throw Error(`A field element is 32 hexadecimal characters; found ${h.length}.`);
  return Uint8Array.from(h.match(/../g)!, (b) => parseInt(b, 16));
}

/** The block read as an ordinary big-endian integer (GCM's bit 0 is this integer's bit 127). */
export function blockToInt(block: Block): bigint {
  let v = 0n;
  for (const b of block) v = (v << 8n) | BigInt(b);
  return v;
}

export function intToBlock(v: bigint): Block {
  const out = new Uint8Array(16);
  for (let i = 15; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}

/** Reverse the order of 128 bits. */
export function reflect128(v: bigint): bigint {
  let r = 0n;
  for (let i = 0; i < 128; i++) { r = (r << 1n) | (v & 1n); v >>= 1n; }
  return r;
}

/** GCM block → polynomial integer whose bit k is the coefficient of x^k. */
export const toPoly = (block: Block): bigint => reflect128(blockToInt(block));
export const fromPoly = (p: bigint): Block => intToBlock(reflect128(p));

// ─── 1. SP 800-38D Algorithm 1, stepped ───

export interface Alg1Step { i: number; xBit: 0 | 1; z: string; v: string; reduced: boolean }
export interface Alg1Result { product: Block; steps: Alg1Step[]; zXors: number; reductions: number }

/** Z_{i+1} = Z_i ⊕ V_i when x_i = 1; V_{i+1} = V_i >> 1, XOR R when the bit shifted out was 1. */
export function algorithm1(x: Block, y: Block): Alg1Result {
  const X = blockToInt(x);
  let Z = 0n, V = blockToInt(y), zXors = 0, reductions = 0;
  const steps: Alg1Step[] = [];
  for (let i = 0; i < 128; i++) {
    const xBit = Number((X >> BigInt(127 - i)) & 1n) as 0 | 1;
    if (xBit) { Z ^= V; zXors++; }
    const lsb = V & 1n;
    V >>= 1n;
    if (lsb) { V ^= R; reductions++; }
    steps.push({ i, xBit, z: hex128(Z), v: hex128(V), reduced: lsb === 1n });
  }
  return { product: intToBlock(Z), steps, zXors, reductions };
}

// ─── 2. Carry-less multiplication and Karatsuba ───

/** Work done by one product: base carry-less multiplies and XORs, by width. */
export interface Work { baseWidth: number; multiplies: number; xors: number; xorBits: number }
export const newWork = (): Work => ({ baseWidth: 0, multiplies: 0, xors: 0, xorBits: 0 });

/** Carry-less (XOR-accumulating) product of two width-bit polynomials: one "CLMUL". */
export function clmul(a: bigint, b: bigint, width: number, work?: Work): bigint {
  if (work) { work.multiplies++; work.baseWidth = width; }
  let r = 0n;
  for (let i = 0; i < width; i++) if ((b >> BigInt(i)) & 1n) r ^= a << BigInt(i);
  return r;
}

function x(a: bigint, b: bigint, width: number, work?: Work): bigint {
  if (work) { work.xors++; work.xorBits += width; }
  return a ^ b;
}

export interface KaratsubaTrace {
  a1: bigint; a0: bigint; b1: bigint; b0: bigint;
  aSum: bigint; bSum: bigint;
  c: bigint; d: bigint; e: bigint; middle: bigint; product: bigint;
}

/**
 * n-bit × n-bit carry-less product by Karatsuba, recursing `levels` times.
 * a = a1·x^h + a0, b = b1·x^h + b0 (h = n/2):
 *   c = a1·b1, d = a0·b0, e = (a0 ⊕ a1)·(b0 ⊕ b1), middle = e ⊕ c ⊕ d,
 *   a·b = c·x^n ⊕ middle·x^h ⊕ d.      Three half-size products, not four.
 */
export function karatsuba(a: bigint, b: bigint, n: number, levels: number, work?: Work, trace?: (t: KaratsubaTrace) => void): bigint {
  if (levels === 0) return clmul(a, b, n, work);
  const h = n / 2, H = BigInt(h), mask = (1n << H) - 1n;
  const a1 = a >> H, a0 = a & mask, b1 = b >> H, b0 = b & mask;
  const c = karatsuba(a1, b1, h, levels - 1, work);
  const d = karatsuba(a0, b0, h, levels - 1, work);
  const aSum = x(a0, a1, h, work), bSum = x(b0, b1, h, work);
  const e = karatsuba(aSum, bSum, h, levels - 1, work);
  const middle = x(x(e, c, n, work), d, n, work);
  // c·x^n and d occupy disjoint halves, so joining them is placement, not an XOR.
  const product = x((c << BigInt(n)) | d, middle << H, n, work);
  trace?.({ a1, a0, b1, b0, aSum, bSum, c, d, e, middle, product });
  return product;
}

/** The four-product split Karatsuba improves on: c, d and both cross terms. */
export function fourProduct(a: bigint, b: bigint, n: number, levels: number, work?: Work): bigint {
  if (levels === 0) return clmul(a, b, n, work);
  const h = n / 2, H = BigInt(h), mask = (1n << H) - 1n;
  const a1 = a >> H, a0 = a & mask, b1 = b >> H, b0 = b & mask;
  const c = fourProduct(a1, b1, h, levels - 1, work);
  const d = fourProduct(a0, b0, h, levels - 1, work);
  const cross = x(fourProduct(a1, b0, h, levels - 1, work), fourProduct(a0, b1, h, levels - 1, work), n, work);
  return x((c << BigInt(n)) | d, cross << H, n, work);
}

// ─── 3. Reduction of the 256-bit product (Gueron–Kounavis) ───

export interface Reduction {
  X3: bigint; X2: bigint; X1: bigint; X0: bigint;
  A: bigint; B: bigint; C: bigint; D: bigint;
  E: bigint; F: bigint; G: bigint; H: bigint; result: bigint;
}

function words(p: bigint): [bigint, bigint, bigint, bigint] {
  return [(p >> 192n) & M64, (p >> 128n) & M64, (p >> 64n) & M64, p & M64];
}

/**
 * Algorithm 4 (non-reflected). The top half [X3:X2] stands for [X3:X2]·x^128,
 * and x^128 ≡ x^7 + x^2 + x + 1. Fold 1: shifting X3 left by 1, 2 and 7 pushes
 * up to seven bits past x^255; A, B, C are those bits (X3 >> 63, 62, 57), and
 * they are folded into X2 first, giving D. Fold 2: [X3:D]·(1 + x + x^2 + x^7)
 * = [X3:D] ⊕ E ⊕ F ⊕ G, XORed into the low half [X1:X0].
 */
export function reduceAlg4(p: bigint): Reduction {
  const [X3, X2, X1, X0] = words(p);
  const A = X3 >> 63n, B = X3 >> 62n, C = X3 >> 57n;
  const D = X2 ^ A ^ B ^ C;
  const XD = (X3 << 64n) | D;
  const E = (XD << 1n) & M128, F = (XD << 2n) & M128, G = (XD << 7n) & M128;
  const H = XD ^ E ^ F ^ G;
  return { X3, X2, X1, X0, A, B, C, D, E, F, G, H, result: ((X1 << 64n) | X0) ^ H };
}

/**
 * Algorithm 5 (reflected, the input already shifted left by one bit). The same
 * folds with every shift direction mirrored: the low-degree half is now [X3:X2],
 * and the bits to fold arrive in [X1:X0].
 */
export function reduceAlg5(p: bigint): Reduction {
  const [X3, X2, X1, X0] = words(p);
  const A = (X0 << 63n) & M64, B = (X0 << 62n) & M64, C = (X0 << 57n) & M64;
  const D = X1 ^ A ^ B ^ C;
  const DX = (D << 64n) | X0;
  const E = DX >> 1n, F = DX >> 2n, G = DX >> 7n;
  const H = DX ^ E ^ F ^ G;
  return { X3, X2, X1, X0, A, B, C, D, E, F, G, H, result: ((X3 << 64n) | X2) ^ H };
}

// ─── Complete multipliers ───

export interface Traced { product: Block; work: Work; karatsuba: KaratsubaTrace; reduction: Reduction }

/** Reflect into polynomial order, Karatsuba, Algorithm 4, reflect back. */
export function mulKaratsuba(a: Block, b: Block, levels = 1): Traced {
  const work = newWork();
  let top!: KaratsubaTrace;
  const product = karatsuba(toPoly(a), toPoly(b), 128, levels, work, (t) => { top = t; });
  const reduction = reduceAlg4(product);
  return { product: fromPoly(reduction.result), work, karatsuba: top, reduction };
}

export interface ReflectedTraced extends Traced { clmul: bigint; shifted: bigint }

/** Karatsuba on the blocks as loaded, then shift left by one, then Algorithm 5. */
export function mulReflected(a: Block, b: Block, levels = 1): ReflectedTraced {
  const work = newWork();
  let top!: KaratsubaTrace;
  const product = karatsuba(blockToInt(a), blockToInt(b), 128, levels, work, (t) => { top = t; });
  // reflect(a)·reflect(b) = reflect(a·b) >> 1 over 256 bits: the left shift puts it back.
  const shifted = product << 1n;
  const reduction = reduceAlg5(shifted);
  return { product: intToBlock(reduction.result), work, karatsuba: top, reduction, clmul: product, shifted };
}

/**
 * DELIBERATELY WRONG CONVENTION. The same Karatsuba and Algorithm 4, but the
 * block is read as a plain big-endian polynomial (most significant bit = x^127)
 * with no reflection. It is still a field — just not GCM's representation.
 */
export function mulPlainOrder(a: Block, b: Block): Block {
  return intToBlock(reduceAlg4(karatsuba(blockToInt(a), blockToInt(b), 128, 1)).result);
}

export type Multiplier = (a: Block, b: Block) => Block;

/** GHASH_H over AAD, ciphertext and the length block, with any multiplier; returns every X_i. */
export function ghashWith(mul: Multiplier, h: Block, aad: Uint8Array, ct: Uint8Array): { ghash: Block; xs: Block[] } {
  const xs: Block[] = [];
  let acc: Block = new Uint8Array(16);
  const absorb = (block: Block): void => {
    const sum = acc.map((v, i) => v ^ block[i]);
    acc = mul(sum, h);
    xs.push(acc);
  };
  for (const data of [aad, ct]) {
    for (let off = 0; off < data.length; off += 16) {
      const block = new Uint8Array(16);
      block.set(data.subarray(off, Math.min(off + 16, data.length)));
      absorb(block);
    }
  }
  const len = new Uint8Array(16), view = new DataView(len.buffer);
  view.setBigUint64(0, BigInt(aad.length) * 8n, false);
  view.setBigUint64(8, BigInt(ct.length) * 8n, false);
  absorb(len);
  return { ghash: acc, xs };
}

// ─── Property checks for the negative claim ───

export interface PropertyCheck { name: string; pass: boolean; trials: number }

const equal = (a: Block, b: Block): boolean => a.length === b.length && a.every((v, i) => v === b[i]);
const xorBlock = (a: Block, b: Block): Block => a.map((v, i) => v ^ b[i]);

/**
 * The checks a naive test suite writes: commutative, associative, distributive
 * over XOR, and a·1 = a with "1" written the obvious way, 00 … 01.
 */
export function naivePropertyChecks(mul: Multiplier, trials: number, random: () => Block): PropertyCheck[] {
  const one = intToBlock(1n);
  const counts = { commutative: 0, associative: 0, distributive: 0, identity: 0 };
  for (let t = 0; t < trials; t++) {
    const a = random(), b = random(), c = random();
    if (equal(mul(a, b), mul(b, a))) counts.commutative++;
    if (equal(mul(mul(a, b), c), mul(a, mul(b, c)))) counts.associative++;
    if (equal(mul(a, xorBlock(b, c)), xorBlock(mul(a, b), mul(a, c)))) counts.distributive++;
    if (equal(mul(a, one), a)) counts.identity++;
  }
  return [
    { name: 'a·b = b·a', pass: counts.commutative === trials, trials },
    { name: '(a·b)·c = a·(b·c)', pass: counts.associative === trials, trials },
    { name: 'a·(b ⊕ c) = a·b ⊕ a·c', pass: counts.distributive === trials, trials },
    { name: 'a·1 = a with 1 = 00…01', pass: counts.identity === trials, trials },
  ];
}

export { M128 };
