import { describe, expect, it } from 'vitest';
import {
  algorithm1, blockToInt, fourProduct, fromPoly, ghashWith, hex128, hex256, hex64, intToBlock, karatsuba,
  mulKaratsuba, mulPlainOrder, mulReflected, naivePropertyChecks, newWork, parseBlock, R, reflect128, toPoly,
  type Block, type Multiplier,
} from './gf128';
import { gfmul } from './forbidden';
import { ecbEncryptBlock } from './ecb';

const hex = (b: Uint8Array): string => Array.from(b, (v) => v.toString(16).padStart(2, '0')).join('');
const h = (s: string): Uint8Array<ArrayBuffer> => {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
};

// Published values: McGrew & Viega, "The Galois/Counter Mode of Operation (GCM)",
// Appendix B. Test Case 2 prints X1 = C1·H and GHASH; Test Cases 3 and 4 print
// every X_i of a multi-block GHASH (Case 4 adds AAD and a partial final block).
const TC2 = {
  H: '66e94bd4ef8a2c3b884cfa59ca342b2e', C: '0388dace60b6a392f328c2b971b2fe78',
  X1: '5e2ec746917062882c85b0685353deb7', GHASH: 'f38cbb1ad69223dcc3457ae5b6b0f885',
};
const TC3 = {
  K: 'feffe9928665731c6d6a8f9467308308', IV: 'cafebabefacedbaddecaf888',
  P: 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255',
  H: 'b83b533708bf535d0aa6e52980d53b78',
  C: '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985',
  X: ['59ed3f2bb1a0aaa07c9f56c6a504647b', 'b714c9048389afd9f9bc5c1d4378e052', '47400c6577b1ee8d8f40b2721e86ff10', '4796cf49464704b5dd91f159bb1b7f95'],
  GHASH: '7f1b32b81b820d02614f8895ac1d4eac', EKY0: '3247184b3c4f69a44dbcd22887bbb418', T: '4d5c2af327cd64a62cf35abd2ba6fab4',
};
const TC4 = {
  A: 'feedfacedeadbeeffeedfacedeadbeefabaddad2',
  C: '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091',
  X: ['ed56aaf8a72d67049fdb9228edba1322', 'cd47221ccef0554ee4bb044c88150352', '54f5e1b2b5a8f9525c23924751a3ca51',
    '324f585c6ffc1359ab371565d6c45f93', 'ca7dd446af4aa70cc3c0cd5abba6aa1c', '1590df9b2eb6768289e57d56274c8570'],
  GHASH: '698e57f70e6ecc7fd9463b7260a9ae5f',
};

// Derived independently by scripts/gf128-independent.py (long division over
// Python integers, written from the spec and the Intel white paper, sharing no
// code with src/). Not published values: labelled as derived.
const DERIVED_TC2 = {
  Xpoly: '1e7f4d8e9d4314cf49c56d06735b11c0', Hpoly: '74d42c539a5f3211dc3451f72bd29766',
  c: '05c70e03573fbe71119ecdc1bdabd63f', d: '316a10be2587e2a248f03c08c1756c80',
  e: '23a3587be7e11d107fad001e7535fafd', middle: '170e46c6955941c326c3f1d709eb4042',
  product: '05c70e03573fbe7106908b0728f297fc17a9e1692c6ca2e048f03c08c1756c80',
  alg4: { C: '0000000000000002', D: '06908b0728f297fe', E: '0b8e1c06ae7f7ce20d21160e51e52ffc', F: '171c380d5cfef9c41a422c1ca3ca5ff8',
    G: 'e38701ab9fdf388348458394794bff00', H: 'fad22ba33a6103d459b63281a39618fa', result: 'ed7bcaca160da13411460e8962e3747a' },
  alg5: { clmul: '009b5741881e078903a29b1a4b43caf41ff4a78a706884b0473efe75603871d0',
    shifted: '0136ae83103c0f1207453634968795e83fe94f14e0d109608e7dfceac070e3a0', D: '7fe94f14e0d10960' },
  plainGhashTc2: '74ad5b0532a29c073000acf38f6fe892', plainGhashTc3: 'bb6731cc4f09c51321dc45bcdf9cc895',
};

const MULTIPLIERS: Record<string, Multiplier> = {
  'SP 800-38D Algorithm 1': (a, b) => algorithm1(a, b).product,
  'Karatsuba + Algorithm 4': (a, b) => mulKaratsuba(a, b, 1).product,
  'Karatsuba to 32 bits + Algorithm 4': (a, b) => mulKaratsuba(a, b, 2).product,
  'reflected Karatsuba + shift + Algorithm 5': (a, b) => mulReflected(a, b, 1).product,
  "lab's forbidden-attack gfmul": (a, b) => gfmul(a, b),
};

// Deterministic xorshift so failures reproduce; not a security RNG.
function seeded(seed: number): () => Block {
  let s = seed >>> 0;
  return () => Uint8Array.from({ length: 16 }, () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s & 0xff; });
}

describe('GF(2^128) field conventions', () => {
  it('GF128 reflection: 80…00 is the field 1, 00…01 is x^127, and R is 1 + x + x^2 + x^7', () => {
    expect(toPoly(h('80' + '00'.repeat(15)))).toBe(1n);
    expect(toPoly(h('00'.repeat(15) + '01'))).toBe(1n << 127n);
    expect(reflect128(R)).toBe(0x87n);
    const v = blockToInt(h(TC2.H));
    expect(reflect128(reflect128(v))).toBe(v);
    expect(hex128(toPoly(h(TC2.C)))).toBe(DERIVED_TC2.Xpoly);
    expect(hex128(toPoly(h(TC2.H)))).toBe(DERIVED_TC2.Hpoly);
    expect(hex(fromPoly(toPoly(h(TC2.C))))).toBe(TC2.C);
  });

  it('GF128 parseBlock refuses a wrong length and non-hexadecimal input', () => {
    expect(() => parseBlock('0'.repeat(31))).toThrow(/32 hexadecimal characters; found 31/);
    expect(() => parseBlock('g'.repeat(32))).toThrow(/32 hexadecimal/);
    expect(hex(parseBlock(` ${TC2.H.toUpperCase()} `))).toBe(TC2.H);
  });
});

describe('GF(2^128) published vectors', () => {
  for (const [name, mul] of Object.entries(MULTIPLIERS)) {
    it(`GF128 ${name}: Test Case 2 X1 = C·H and GHASH`, () => {
      expect(hex(mul(h(TC2.C), h(TC2.H)))).toBe(TC2.X1);
      expect(hex(ghashWith(mul, h(TC2.H), new Uint8Array(), h(TC2.C)).ghash)).toBe(TC2.GHASH);
    });
    it(`GF128 ${name}: Test Case 3 X1–X4 and GHASH over five blocks`, () => {
      const { ghash, xs } = ghashWith(mul, h(TC3.H), new Uint8Array(), h(TC3.C));
      expect(xs.slice(0, 4).map(hex)).toEqual(TC3.X);
      expect(hex(ghash)).toBe(TC3.GHASH);
    });
    it(`GF128 ${name}: Test Case 4 with AAD and a partial block`, () => {
      const { ghash, xs } = ghashWith(mul, h(TC3.H), h(TC4.A), h(TC4.C));
      expect(xs.slice(0, 6).map(hex)).toEqual(TC4.X);
      expect(hex(ghash)).toBe(TC4.GHASH);
    });
  }

  it('GF128 Test Case 3 tag = GHASH ⊕ E(K, Y0), checked against WebCrypto AES-GCM', async () => {
    const raw = h(TC3.K);
    const cbc = await crypto.subtle.importKey('raw', raw, 'AES-CBC', false, ['encrypt']);
    const gcm = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
    expect(hex(await ecbEncryptBlock(cbc, new Uint8Array(16)))).toBe(TC3.H);
    const eky0 = await ecbEncryptBlock(cbc, h(TC3.IV + '00000001'));
    expect(hex(eky0)).toBe(TC3.EKY0);
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: h(TC3.IV) }, gcm, h(TC3.P)));
    expect(hex(sealed.slice(0, 64))).toBe(TC3.C);
    expect(hex(sealed.slice(64))).toBe(TC3.T);
    for (const mul of Object.values(MULTIPLIERS)) {
      const g = ghashWith(mul, h(TC3.H), new Uint8Array(), h(TC3.C)).ghash;
      expect(hex(g.map((v, i) => v ^ eky0[i]))).toBe(hex(sealed.slice(64)));
    }
  });
});

describe('GF(2^128) Karatsuba and reduction, step by step', () => {
  it('GF128 Karatsuba intermediates match the independent derivation (Test Case 2)', () => {
    const r = mulKaratsuba(h(TC2.C), h(TC2.H), 1), k = r.karatsuba;
    expect([hex128(k.c), hex128(k.d), hex128(k.e), hex128(k.middle), hex256(k.product)])
      .toEqual([DERIVED_TC2.c, DERIVED_TC2.d, DERIVED_TC2.e, DERIVED_TC2.middle, DERIVED_TC2.product]);
    expect(k.middle).toBe(k.e ^ k.c ^ k.d);
    expect(k.aSum).toBe(k.a0 ^ k.a1);
  });

  it('GF128 Algorithm 4 folds match the independent derivation (Test Case 2)', () => {
    const red = mulKaratsuba(h(TC2.C), h(TC2.H), 1).reduction;
    const got = { C: hex64(red.C), D: hex64(red.D), E: hex128(red.E), F: hex128(red.F), G: hex128(red.G), H: hex128(red.H), result: hex128(red.result) };
    expect(got).toEqual(DERIVED_TC2.alg4);
    expect(hex(fromPoly(red.result))).toBe(TC2.X1);
  });

  it('GF128 Algorithm 5 needs the one-bit left shift (Test Case 2)', () => {
    const r = mulReflected(h(TC2.C), h(TC2.H), 1);
    expect(hex256(r.clmul)).toBe(DERIVED_TC2.alg5.clmul);
    expect(hex256(r.shifted)).toBe(DERIVED_TC2.alg5.shifted);
    expect(hex64(r.reduction.D)).toBe(DERIVED_TC2.alg5.D);
    expect(hex(r.product)).toBe(TC2.X1);
  });

  it('GF128 fold 1 is exercised: inputs whose top word overflows still agree', () => {
    const ones = h('ff'.repeat(16));
    const red = mulKaratsuba(ones, ones, 1).reduction;
    expect(red.A | red.B | red.C).not.toBe(0n);
    expect(hex(mulKaratsuba(ones, ones, 1).product)).toBe(hex(gfmul(ones, ones)));
  });

  it('GF128 Karatsuba counts: 3 and 9 base products against 4 and 16, with more XOR work', () => {
    const a = toPoly(h(TC2.C)), b = toPoly(h(TC2.H));
    const counts = [1, 2].map((levels) => {
      const k = newWork(), f = newWork();
      expect(karatsuba(a, b, 128, levels, k)).toBe(fourProduct(a, b, 128, levels, f));
      return { levels, k: [k.baseWidth, k.multiplies, k.xors, k.xorBits], f: [f.baseWidth, f.multiplies, f.xors, f.xorBits] };
    });
    // One level: products 3 vs 4. XORs: 2 operand sums of 64 bits, 2 middle sums and 1 recombination of 128 bits,
    // against one cross-term sum and one recombination of 128 bits.
    expect(counts[0]).toEqual({ levels: 1, k: [64, 3, 5, 512], f: [64, 4, 2, 256] });
    // Two levels: each of the three (four) 64-bit products is itself a level of 64-bit Karatsuba (split).
    expect(counts[1]).toEqual({ levels: 2, k: [32, 9, 5 + 3 * 5, 512 + 3 * 256], f: [32, 16, 2 + 4 * 2, 256 + 4 * 128] });
  });

  it('GF128 all multipliers agree on 400 seeded random pairs and on edge elements', () => {
    const rnd = seeded(0x5eed128);
    const specials = ['00'.repeat(16), '80' + '00'.repeat(15), '00'.repeat(15) + '01', 'ff'.repeat(16), 'e1' + '00'.repeat(15)].map(h);
    const pairs: [Block, Block][] = [];
    for (const a of specials) for (const b of specials) pairs.push([a, b]);
    for (let i = 0; i < 400; i++) pairs.push([rnd(), rnd()]);
    for (const [a, b] of pairs) {
      const expected = hex(gfmul(a, b));
      for (const [name, mul] of Object.entries(MULTIPLIERS)) expect(hex(mul(a, b)), name).toBe(expected);
    }
  });
});

describe('GF(2^128) negative claim: a consistent field in the wrong representation', () => {
  it('GF128 plain-order multiplier passes every naive property check yet misses Test Cases 2 and 3', () => {
    const checks = naivePropertyChecks(mulPlainOrder, 64, seeded(7));
    expect(checks.map((c) => c.pass)).toEqual([true, true, true, true]);
    expect(hex(ghashWith(mulPlainOrder, h(TC2.H), new Uint8Array(), h(TC2.C)).ghash)).toBe(DERIVED_TC2.plainGhashTc2);
    expect(DERIVED_TC2.plainGhashTc2).not.toBe(TC2.GHASH);
    expect(hex(ghashWith(mulPlainOrder, h(TC3.H), new Uint8Array(), h(TC3.C)).ghash)).toBe(DERIVED_TC2.plainGhashTc3);
    expect(DERIVED_TC2.plainGhashTc3).not.toBe(TC3.GHASH);
  });

  it('GF128 the naive identity check rejects the correct GCM multiplier', () => {
    const checks = naivePropertyChecks((a, b) => algorithm1(a, b).product, 16, seeded(9));
    expect(checks.map((c) => c.pass)).toEqual([true, true, true, false]);
    const one = h('80' + '00'.repeat(15)), v = h(TC2.H);
    expect(hex(algorithm1(v, one).product)).toBe(TC2.H);
    expect(hex(intToBlock(blockToInt(v)))).toBe(TC2.H);
  });
});
