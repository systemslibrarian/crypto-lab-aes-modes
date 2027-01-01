/**
 * gf128Panel.ts — the GF(2^128) tab: GHASH's field arithmetic, inspectable.
 * Every displayed value is computed here from the inputs; published values are
 * only compared against, never displayed as results.
 */
import {
  algorithm1, fourProduct, ghashWith, hex128, hex256, hex64, mulKaratsuba, mulPlainOrder, mulReflected,
  naivePropertyChecks, newWork, parseBlock, R, reflect128, toPoly, type Block, type Multiplier,
} from './gf128';
import { gfmul } from './forbidden';
import { ecbEncryptBlock } from './ecb';
import { hexEncode } from './ui';

/** McGrew & Viega, "The Galois/Counter Mode of Operation (GCM)", Appendix B. */
export const GF_VECTORS = {
  tc2: { label: 'Test Case 2: X₁ = C₁·H', x: '0388dace60b6a392f328c2b971b2fe78', h: '66e94bd4ef8a2c3b884cfa59ca342b2e', published: '5e2ec746917062882c85b0685353deb7' },
  tc3a: { label: 'Test Case 3: X₁ = C₁·H', x: '42831ec2217774244b7221b784d0d49c', h: 'b83b533708bf535d0aa6e52980d53b78', published: '59ed3f2bb1a0aaa07c9f56c6a504647b' },
  // X₂ = (X₁ ⊕ C₂)·H; the input below is X₁ ⊕ C₂ with both values as printed in Test Case 3.
  tc3b: { label: 'Test Case 3: X₂ = (X₁ ⊕ C₂)·H', x: 'ba471e049da20e40495e28e58ca8c555', h: 'b83b533708bf535d0aa6e52980d53b78', published: 'b714c9048389afd9f9bc5c1d4378e052' },
} as const;
const TC3 = {
  K: 'feffe9928665731c6d6a8f9467308308', IV: 'cafebabefacedbaddecaf888',
  P: 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255',
  C: '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985',
  H: 'b83b533708bf535d0aa6e52980d53b78',
  X: ['59ed3f2bb1a0aaa07c9f56c6a504647b', 'b714c9048389afd9f9bc5c1d4378e052', '47400c6577b1ee8d8f40b2721e86ff10', '4796cf49464704b5dd91f159bb1b7f95'],
  GHASH: '7f1b32b81b820d02614f8895ac1d4eac', T: '4d5c2af327cd64a62cf35abd2ba6fab4',
};
const TC2_GHASH = { C: '0388dace60b6a392f328c2b971b2fe78', H: '66e94bd4ef8a2c3b884cfa59ca342b2e', GHASH: 'f38cbb1ad69223dcc3457ae5b6b0f885' };

const h = (s: string): Uint8Array<ArrayBuffer> => {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
};
const bits8 = (b: number): string => b.toString(2).padStart(8, '0');

export const METHODS: readonly { id: string; name: string; mul: (levels: number) => Multiplier }[] = [
  { id: 'alg1', name: 'SP 800-38D Algorithm 1 (bit-serial)', mul: () => (a, b) => algorithm1(a, b).product },
  { id: 'karatsuba', name: 'Karatsuba + Algorithm 4 (reflect, multiply, reduce, reflect back)', mul: (l) => (a, b) => mulKaratsuba(a, b, l).product },
  { id: 'reflected', name: 'Karatsuba on blocks as loaded + shift left 1 + Algorithm 5', mul: (l) => (a, b) => mulReflected(a, b, l).product },
  { id: 'lab', name: "This lab's GHASH multiplier (gfmul, used by the forbidden attack)", mul: () => (a, b) => gfmul(a, b) },
];

export function mountGF128Panel(): void {
  if (!document.getElementById('panel-gf128')) return;
  const el = <T extends HTMLElement = HTMLElement>(id: string): T => document.getElementById('gf-' + id) as T;
  const input = (id: string): HTMLInputElement => el<HTMLInputElement>(id);
  let epoch = 0;
  let steps: ReturnType<typeof algorithm1>['steps'] = [];
  const OUTPUTS = ['conventions', 'schoolbook', 'step', 'karatsuba', 'reduction', 'reflected', 'agreement', 'raw', 'ghash'];

  function retire(reason: string): void {
    epoch++; steps = [];
    for (const id of OUTPUTS) { el(id).replaceChildren(); delete el(id).dataset.verdict; }
    el('raw-box').hidden = true;
    el<HTMLButtonElement>('step-prev').disabled = true; el<HTMLButtonElement>('step-next').disabled = true;
    el('notice').textContent = reason;
  }
  function line(parent: HTMLElement, text: string, attrs: Record<string, string> = {}): HTMLParagraphElement {
    const p = document.createElement('p'); p.textContent = text;
    for (const [k, v] of Object.entries(attrs)) p.dataset[k] = v;
    parent.append(p); return p;
  }
  function hexLine(parent: HTMLElement, label: string, value: string, key: string): void {
    const p = document.createElement('p'); p.className = 'gf-row'; p.dataset.key = key;
    const b = document.createElement('strong'); b.textContent = `${label}: `;
    const c = document.createElement('code'); c.textContent = value;
    p.append(b, c); parent.append(p);
  }

  function showStep(i: number): void {
    if (!steps.length) return;
    const k = Math.max(0, Math.min(127, i));
    input('step-index').value = String(k);
    const s = steps[k];
    el('step').replaceChildren();
    line(el('step'), `Step ${k}: x${k} = ${s.xBit}. ${s.xBit ? 'Z ← Z ⊕ V.' : 'Z unchanged.'} V ← V >> 1${s.reduced ? ', and the bit shifted out was 1, so V ⊕= R' : ' (the bit shifted out was 0, no reduction)'}.`, { index: String(k) });
    hexLine(el('step'), `Z after step ${k}`, s.z, 'z');
    hexLine(el('step'), `V after step ${k}`, s.v, 'v');
    el<HTMLButtonElement>('step-prev').disabled = k === 0;
    el<HTMLButtonElement>('step-next').disabled = k === 127;
  }

  function multiply(): void {
    let x: Block, y: Block;
    try { x = parseBlock(input('x').value); y = parseBlock(input('h').value); } catch (e) {
      retire(`Refused: ${(e as Error).message} Nothing was computed.`); return;
    }
    retire('');
    const levels = Number(el<HTMLSelectElement>('levels').value);
    const a1 = algorithm1(x, y);
    const kar = mulKaratsuba(x, y, levels);
    const refl = mulReflected(x, y, levels);
    const xPoly = toPoly(x), yPoly = toPoly(y);

    // 1. Conventions
    const conv = el('conventions');
    line(conv, `Byte 0 of X is ${x[0].toString(16).padStart(2, '0')} = ${bits8(x[0])}. Read left to right, those bits are the coefficients of x⁰, x¹, … x⁷: the first bit of the block is the LOWEST power. An ordinary big-endian reading makes it the highest, so GCM's order looks backwards.`);
    hexLine(conv, 'X as written (GCM order)', hexEncode(x), 'x');
    hexLine(conv, 'X as an ordinary polynomial (bit k = coefficient of xᵏ; the 128 bits reversed)', hex128(xPoly), 'xPoly');
    hexLine(conv, 'H as an ordinary polynomial', hex128(yPoly), 'hPoly');
    hexLine(conv, 'The field’s 1 in GCM order (x⁰ is the first bit)', '80' + '00'.repeat(15), 'one');
    hexLine(conv, 'R in GCM order: 1 + x + x² + x⁷, the low terms of the field polynomial', hex128(R), 'R');
    hexLine(conv, 'The same R reversed into ordinary order', hex128(reflect128(R)), 'Rpoly');
    hexLine(conv, 'Way 1 — Algorithm 1 directly on the GCM-order blocks', hexEncode(a1.product), 'way1');
    hexLine(conv, 'Way 2 — ordinary product mod x¹²⁸ + x⁷ + x² + x + 1 (ordinary order)', hex128(kar.reduction.result), 'way2Poly');
    hexLine(conv, 'Way 2, reversed back into GCM order', hexEncode(kar.product), 'way2');
    const same = hexEncode(a1.product) === hexEncode(kar.product);
    line(conv, same ? '✓ The two ways give the same element: the field is the same, only the bit order on paper differs.' : '⚠ The two ways disagree.', { verdict: same ? 'same' : 'different' });

    // 2. Schoolbook
    steps = a1.steps;
    line(el('schoolbook'), `128 steps, one per bit of X. Z received V ${a1.zXors} times (X has ${a1.zXors} one bits); V had R folded in ${a1.reductions} times. Product Z = ${hexEncode(a1.product)}.`, { zxors: String(a1.zXors), reductions: String(a1.reductions) });
    showStep(Number(input('step-index').value) || 0);

    // 3. Karatsuba
    const k = kar.karatsuba, kk = el('karatsuba');
    line(kk, 'On the ordinary polynomials: a = a₁·x⁶⁴ + a₀ and b = b₁·x⁶⁴ + b₀.');
    for (const [label, v, key] of [['a₁', k.a1, 'a1'], ['a₀', k.a0, 'a0'], ['b₁', k.b1, 'b1'], ['b₀', k.b0, 'b0'], ['a₀ ⊕ a₁', k.aSum, 'aSum'], ['b₀ ⊕ b₁', k.bSum, 'bSum']] as const) hexLine(kk, label, hex64(v), key);
    for (const [label, v, key] of [['c = a₁·b₁', k.c, 'c'], ['d = a₀·b₀', k.d, 'd'], ['e = (a₀ ⊕ a₁)·(b₀ ⊕ b₁)', k.e, 'e'], ['middle = e ⊕ c ⊕ d (= a₁b₀ ⊕ a₀b₁)', k.middle, 'middle']] as const) hexLine(kk, label, hex128(v), key);
    hexLine(kk, 'a·b = c·x¹²⁸ ⊕ middle·x⁶⁴ ⊕ d (255-bit product, top bit always 0)', hex256(k.product), 'product');
    const split = newWork();
    const splitProduct = fourProduct(xPoly, yPoly, 128, levels, split);
    const w = kar.work;
    line(kk, `Karatsuba, ${levels} level${levels > 1 ? 's' : ''}: ${w.multiplies} carry-less ${w.baseWidth}×${w.baseWidth} products, ${w.xors} XORs (${w.xorBits} bits). Four-product split: ${split.multiplies} products, ${split.xors} XORs (${split.xorBits} bits). Same 255-bit product: ${splitProduct === k.product ? 'yes' : 'NO'}.`, { multiplies: String(w.multiplies), split: String(split.multiplies) });
    line(kk, levels > 1 ? 'Each 64×64 product above was itself split into three 32×32 products.' : 'Choose 2 levels to split each 64×64 product again into three 32×32 products.');

    // 4. Reduction
    const r = kar.reduction, rr = el('reduction');
    for (const [label, v, key] of [['X₃', r.X3, 'X3'], ['X₂', r.X2, 'X2'], ['X₁', r.X1, 'X1'], ['X₀', r.X0, 'X0']] as const) hexLine(rr, `${label} (64-bit word)`, hex64(v), key);
    line(rr, 'The top half [X₃:X₂] stands for [X₃:X₂]·x¹²⁸, and x¹²⁸ ≡ x⁷ + x² + x + 1.');
    line(rr, 'Fold 1: shifting X₃ left by 1, 2 and 7 would push bits beyond x²⁵⁵. Those bits are A = X₃ >> 63, B = X₃ >> 62, C = X₃ >> 57. Fold them in first: D = X₂ ⊕ A ⊕ B ⊕ C.');
    for (const [label, v, key] of [['A', r.A, 'A'], ['B', r.B, 'B'], ['C', r.C, 'C'], ['D', r.D, 'D']] as const) hexLine(rr, label, hex64(v), key);
    line(rr, 'Fold 2: multiply [X₃:D] by 1 + x + x² + x⁷ with three shifts, and XOR it into the low half.');
    for (const [label, v, key] of [['E = [X₃:D] << 1', r.E, 'E'], ['F = [X₃:D] << 2', r.F, 'F'], ['G = [X₃:D] << 7', r.G, 'G'], ['H = [X₃:D] ⊕ E ⊕ F ⊕ G', r.H, 'H'], ['Result = [X₁:X₀] ⊕ H (ordinary order)', r.result, 'result']] as const) hexLine(rr, label, hex128(v), key);
    hexLine(rr, 'Result in GCM order', hexEncode(kar.product), 'gcm');

    const f = el('reflected'), rf = refl.reduction;
    line(f, 'Implementations skip the 128-bit reversal. Multiply the blocks exactly as loaded (each still reversed), and the 255-bit product comes out reversed AND one place short. Shift it left by one bit, then run the same folds mirrored (Algorithm 5).');
    hexLine(f, 'Carry-less product of the blocks as loaded', hex256(refl.clmul), 'clmul');
    hexLine(f, 'Shifted left by one bit', hex256(refl.shifted), 'shifted');
    hexLine(f, 'D = X₁ ⊕ (X₀ << 63) ⊕ (X₀ << 62) ⊕ (X₀ << 57)', hex64(rf.D), 'D');
    hexLine(f, 'H = [D:X₀] ⊕ [D:X₀]>>1 ⊕ [D:X₀]>>2 ⊕ [D:X₀]>>7', hex128(rf.H), 'H');
    hexLine(f, 'Result = [X₃:X₂] ⊕ H, already in GCM order', hexEncode(refl.product), 'result');

    // 5. Agreement
    const ag = el('agreement');
    const results = METHODS.map((m) => ({ id: m.id, name: m.name, value: hexEncode(m.mul(levels)(x, y)) }));
    for (const m of results) hexLine(ag, m.name, m.value, m.id);
    const agree = results.every((m) => m.value === results[0].value);
    ag.dataset.verdict = agree ? 'agree' : 'disagree';
    line(ag, agree ? `✓ All ${results.length} methods agree.` : '⚠ The methods DISAGREE.');
    const preset = Object.values(GF_VECTORS).find((v) => v.x === hexEncode(x) && v.h === hexEncode(y));
    if (preset) line(ag, `${preset.label}, as printed by McGrew and Viega: ${preset.published} — ${preset.published === results[0].value ? 'matches' : 'does NOT match'}.`, { published: preset.published === results[0].value ? 'match' : 'mismatch' });

    const raw = {
      x: hexEncode(x), h: hexEncode(y), levels, algorithm1: { product: hexEncode(a1.product), zXors: a1.zXors, reductions: a1.reductions },
      karatsuba: { a1: hex64(k.a1), a0: hex64(k.a0), b1: hex64(k.b1), b0: hex64(k.b0), c: hex128(k.c), d: hex128(k.d), e: hex128(k.e), middle: hex128(k.middle), product: hex256(k.product), work: w, fourProductWork: split },
      alg4: Object.fromEntries(Object.entries(r).map(([key, v]) => [key, ['X3', 'X2', 'X1', 'X0', 'A', 'B', 'C', 'D'].includes(key) ? hex64(v) : hex128(v)])),
      alg5: { clmul: hex256(refl.clmul), shifted: hex256(refl.shifted), D: hex64(rf.D), H: hex128(rf.H), product: hexEncode(refl.product) },
      methods: results,
    };
    el('raw').textContent = JSON.stringify(raw, null, 2);
    el('raw-box').hidden = false;
  }

  async function runGhash(): Promise<void> {
    const v = epoch, out = el('ghash');
    out.replaceChildren(); delete out.dataset.verdict;
    const levels = Number(el<HTMLSelectElement>('levels').value);
    const key = h(TC3.K);
    const cbc = await crypto.subtle.importKey('raw', key, 'AES-CBC', false, ['encrypt']);
    const gcm = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
    const H = await ecbEncryptBlock(cbc, new Uint8Array(16));
    const ekY0 = await ecbEncryptBlock(cbc, h(TC3.IV + '00000001'));
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: h(TC3.IV) }, gcm, h(TC3.P)));
    const ct = sealed.slice(0, sealed.length - 16), tag = hexEncode(sealed.slice(sealed.length - 16));
    if (v !== epoch) return;
    line(out, `Test Case 3 under WebCrypto: H = AES_K(0¹²⁸) = ${hexEncode(H)}; E(K, Y₀) = ${hexEncode(ekY0)}; WebCrypto's AES-GCM tag = ${tag}. GHASH absorbs four ciphertext blocks and the length block.`, { h: hexEncode(H), eky0: hexEncode(ekY0), tag });
    let all = true;
    for (const m of METHODS) {
      const { ghash, xs } = ghashWith(m.mul(levels), H, new Uint8Array(), ct);
      const mine = hexEncode(ghash.map((b, i) => b ^ ekY0[i]));
      const xsOk = xs.slice(0, 4).every((xi, i) => hexEncode(xi) === TC3.X[i]);
      const ok = xsOk && hexEncode(ghash) === TC3.GHASH && mine === tag && tag === TC3.T;
      all &&= ok;
      line(out, `${ok ? '✓' : '⚠'} ${m.name}: X₁…X₄ ${xsOk ? 'match' : 'do NOT match'} the printed values; GHASH ${hexEncode(ghash)}; GHASH ⊕ E(K, Y₀) = ${mine} ${mine === tag ? 'equals' : 'differs from'} WebCrypto's tag.`, { method: m.id, ghash: hexEncode(ghash), verdict: ok ? 'pass' : 'fail' });
    }
    out.dataset.verdict = all ? 'agree' : 'disagree';
  }

  async function runNegative(): Promise<void> {
    const v = epoch, out = el('negative');
    out.replaceChildren(); out.className = 'gf-output'; delete out.dataset.verdict;
    const random = (): Block => crypto.getRandomValues(new Uint8Array(16));
    const plainChecks = naivePropertyChecks(mulPlainOrder, 32, random);
    const gcmChecks = naivePropertyChecks((a, b) => algorithm1(a, b).product, 32, random);
    const key = h(TC3.K);
    const cbc = await crypto.subtle.importKey('raw', key, 'AES-CBC', false, ['encrypt']);
    const gcm = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
    const H = await ecbEncryptBlock(cbc, new Uint8Array(16)), ekY0 = await ecbEncryptBlock(cbc, h(TC3.IV + '00000001'));
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: h(TC3.IV) }, gcm, h(TC3.P)));
    if (v !== epoch) return;
    const tc2 = hexEncode(ghashWith(mulPlainOrder, h(TC2_GHASH.H), new Uint8Array(), h(TC2_GHASH.C)).ghash);
    const tc3 = ghashWith(mulPlainOrder, H, new Uint8Array(), sealed.slice(0, 64)).ghash;
    const tag = hexEncode(tc3.map((b, i) => b ^ ekY0[i])), realTag = hexEncode(sealed.slice(64));
    const propsPass = plainChecks.every((c) => c.pass);
    const wrong = tc2 !== TC2_GHASH.GHASH && hexEncode(tc3) !== TC3.GHASH && tag !== realTag;
    const heading = document.createElement('p'); heading.className = 'gf-verdict';
    heading.textContent = propsPass && wrong
      ? '⚠ PASSES EVERY PROPERTY CHECK — AND COMPUTES THE WRONG GHASH. Plain big-endian bit order is still a field, so algebra tests cannot see the mistake; only GCM’s published vectors can.'
      : propsPass ? 'The plain-order multiplier matched the published values — unexpected.' : 'A property check failed for the plain-order multiplier — unexpected.';
    out.append(heading);
    out.className = propsPass && wrong ? 'gf-alarm' : 'gf-output';
    out.dataset.verdict = propsPass && wrong ? 'wrong-representation' : 'unexpected';
    for (const c of plainChecks) line(out, `${c.pass ? '✓' : '⚠'} plain order, ${c.name}: ${c.pass ? 'passes' : 'fails'} on ${c.trials} random triples`, { check: c.name, verdict: c.pass ? 'pass' : 'fail' });
    const gcmIdentity = gcmChecks[3];
    line(out, `The same identity check ${gcmIdentity.pass ? 'passes' : 'FAILS'} for the correct GCM multiplier, because in GCM order 00…01 is x¹²⁷ and the 1 is 80…00. A naive suite here accepts the wrong multiplier and rejects the right one.`, { gcmIdentity: gcmIdentity.pass ? 'pass' : 'fail' });
    line(out, `Test Case 2 GHASH with plain order: ${tc2}; published ${TC2_GHASH.GHASH} — ${tc2 === TC2_GHASH.GHASH ? 'match' : 'mismatch'}.`, { tc2: tc2 === TC2_GHASH.GHASH ? 'match' : 'mismatch' });
    line(out, `Test Case 3 GHASH with plain order: ${hexEncode(tc3)}; published ${TC3.GHASH}. Its tag ${tag} ${tag === realTag ? 'equals' : 'differs from'} WebCrypto’s ${realTag}, so a real GCM receiver would reject every message it authenticates.`, { tc3: hexEncode(tc3) === TC3.GHASH ? 'match' : 'mismatch', tag: tag === realTag ? 'accepted' : 'rejected' });
    line(out, 'Scope: this is one specific mistake — reading the block in big-endian bit order with no reflection, with correct Karatsuba and reduction. Other bugs fail other checks.');
  }

  input('x').value ||= GF_VECTORS.tc2.x;
  input('h').value ||= GF_VECTORS.tc2.h;
  for (const [id, v] of Object.entries(GF_VECTORS)) {
    el(`preset-${id}`).addEventListener('click', () => { input('x').value = v.x; input('h').value = v.h; multiply(); });
  }
  el('random').addEventListener('click', () => {
    input('x').value = hexEncode(crypto.getRandomValues(new Uint8Array(16)));
    input('h').value = hexEncode(crypto.getRandomValues(new Uint8Array(16)));
    multiply();
  });
  el('multiply').addEventListener('click', multiply);
  for (const id of ['x', 'h', 'levels']) el(id).addEventListener('input', () => retire('Input changed: previous results retired. Press Multiply.'));
  el('levels').addEventListener('change', () => retire('Input changed: previous results retired. Press Multiply.'));
  el('step-prev').addEventListener('click', () => showStep(Number(input('step-index').value) - 1));
  el('step-next').addEventListener('click', () => showStep(Number(input('step-index').value) + 1));
  el('step-index').addEventListener('change', () => showStep(Number(input('step-index').value)));
  el('ghash-run').addEventListener('click', () => { void runGhash(); });
  el('plain-run').addEventListener('click', () => { void runNegative(); });
}
