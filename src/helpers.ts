import { formatCtrBlock } from './ccm-format';
/**
 * helpers.ts — Shared teaching helpers
 *
 * - Glossary tooltips (IV, nonce, AAD, AEAD, tag, GHASH, …)
 * - Predict-before-reveal prompts
 * - Block-level math renderer (P ⊕ prev → AES → C, with real hex)
 * - Self-check quiz handler
 * - XOR utility for math display
 */

import { hexEncode } from './ui';

// ─── Glossary terms ──────────────────────────────────────────────

const GLOSSARY: Record<string, string> = {
  // Every [data-term] in index.html needs an entry here. A term with no entry
  // is skipped by mountGlossary(), but it keeps the .glossary class from the
  // markup — so it still paints a dotted accent underline and a `cursor: help`,
  // still promises a definition, and delivers none: no tooltip, no accessible
  // name, not focusable, nothing on hover. ECB was in exactly that state, in
  // the decision tree above the fold and again in the ECB panel description —
  // the one term this whole lab is built around.
  ECB: 'Electronic Codebook — the mode that encrypts each block independently, with no IV and no chaining, so identical plaintext blocks always produce identical ciphertext blocks. Never appropriate for multi-block data.',
  IV: 'Initialization Vector — a per-message public value that randomizes encryption so the same plaintext never produces the same ciphertext. Must be unpredictable for CBC.',
  Nonce: 'Number used once — a per-message value that must never repeat with the same key. Reuse is catastrophic for CTR/GCM/CCM.',
  AAD: 'Additional Authenticated Data — header/metadata authenticated by the tag but not encrypted. Used to bind ciphertext to a context (e.g. session id).',
  AEAD: 'Authenticated Encryption with Associated Data — modes that provide confidentiality AND integrity in one step (GCM, CCM, ChaCha20-Poly1305).',
  Tag: 'Authentication tag — short MAC appended to ciphertext. Decryption rejects the message if the tag fails to verify.',
  GHASH: 'Galois-field hash function used by GCM to compute the authentication tag over ciphertext and AAD.',
  'CBC-MAC':
    'A MAC built by CBC-encrypting the message with a zero IV and using the final block as the tag. CCM authentication primitive.',
  'PKCS#7':
    'A padding scheme: pad to the next block boundary by appending N bytes each holding value N. Padding-validity leaks are the basis of the padding oracle attack.',
  Counter:
    'In CTR mode, a 16-byte block formed from the nonce + an incrementing counter. AES encrypts each counter to produce keystream blocks.',
  Keystream:
    'The pseudorandom byte stream produced by AES on successive counter blocks. CTR encryption is simply plaintext XOR keystream.',
};

let tipSeq = 0;

function positionGlossaryTip(el: HTMLElement, tip: HTMLElement): void {
  const box = tip.getBoundingClientRect();
  if (!box.width || !box.height) return;
  const anchor = el.getBoundingClientRect();
  const gap = 8;
  // Fixed positioning keeps definitions inside the viewport even when a term
  // is at the end of a line. Clipping overflow would hide the definition.
  const left = Math.max(gap, Math.min(anchor.left, window.innerWidth - box.width - gap));
  const preferredTop = anchor.top - box.height - gap;
  const top = preferredTop >= gap ? preferredTop : anchor.bottom + gap;
  tip.style.left = `${left}px`;
  tip.style.top = `${Math.max(gap, Math.min(top, window.innerHeight - box.height - gap))}px`;
}

export function mountGlossary(): void {
  // Find every span with [data-term] and attach tooltip on hover/focus.
  const terms = document.querySelectorAll<HTMLElement>('[data-term]');
  terms.forEach((el) => {
    const term = el.getAttribute('data-term') ?? '';
    const def = GLOSSARY[term];
    if (!def) return;

    el.classList.add('glossary-term');
    el.setAttribute('tabindex', '0');

    const tip = document.createElement('span');
    tip.className = 'glossary-tip';
    tip.id = `glossary-tip-${++tipSeq}`;
    tip.setAttribute('role', 'tooltip');
    // Built with DOM calls rather than innerHTML. `term` is a [data-term]
    // attribute read, so CodeQL reports js/xss-through-dom here; `def` is a
    // constant from GLOSSARY above. Neither the terms nor the 13 definitions
    // contain a tag -- checked -- and the entities some of them use are already
    // decoded by getAttribute, so textContent renders exactly the same.
    const strong = document.createElement('strong');
    strong.textContent = term;
    tip.append(strong, ` \u2014 ${def}`);
    el.appendChild(tip);
    el.setAttribute('aria-describedby', tip.id);
    el.addEventListener('mouseenter', () => positionGlossaryTip(el, tip));
    el.addEventListener('focus', () => positionGlossaryTip(el, tip));
  });
  const reposition = () => {
    terms.forEach((el) => {
      const tip = el.querySelector<HTMLElement>('.glossary-tip');
      if (tip && el.matches(':hover, :focus-within')) positionGlossaryTip(el, tip);
    });
  };
  window.addEventListener('resize', reposition);
  window.addEventListener('scroll', reposition, { passive: true, capture: true });
}

// ─── Predict-before-reveal prompts ──────────────────────────────

export function mountPredictPrompts(): void {
  const prompts = document.querySelectorAll<HTMLElement>('.predict-prompt');
  prompts.forEach((p) => {
    const btn = p.querySelector<HTMLButtonElement>('.predict-reveal');
    const reveal = p.querySelector<HTMLElement>('.predict-answer');
    if (!btn || !reveal) return;
    reveal.hidden = true;
    btn.addEventListener('click', () => {
      reveal.hidden = !reveal.hidden;
      btn.textContent = reveal.hidden ? 'Reveal' : 'Hide';
      btn.setAttribute('aria-expanded', reveal.hidden ? 'false' : 'true');
    });
  });
}

// ─── XOR utility ────────────────────────────────────────────────

export function xor(a: Uint8Array, b: Uint8Array): Uint8Array {
  const len = Math.min(a.length, b.length);
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = a[i] ^ b[i];
  return out;
}

// ─── Block math renderer ────────────────────────────────────────
//
// Each call replaces the container with a sequence of math rows.
// Rows are short — they pull the first 8 hex chars so the math fits.

function short(bytes: Uint8Array): string {
  const h = hexEncode(bytes);
  return h.length > 16 ? h.slice(0, 16) + '…' : h;
}

export interface MathStep {
  label: string;
  expression: string; // already-formatted hex math, may include unicode ops
  note?: string;
}

export function renderMath(container: HTMLElement, steps: MathStep[]): void {
  container.innerHTML = '';
  steps.forEach((s) => {
    const row = document.createElement('div');
    row.className = 'math-row';
    row.innerHTML = `
      <span class="math-label">${s.label}</span>
      <code class="math-expr">${s.expression}</code>
      ${s.note ? `<span class="math-note">${s.note}</span>` : ''}
    `;
    container.appendChild(row);
  });
}

// Helpers for each mode to build their math steps.

export function ecbMath(
  plaintextPadded: Uint8Array,
  ciphertext: Uint8Array,
  blockSize = 16,
  maxBlocks = 3
): MathStep[] {
  const steps: MathStep[] = [];
  const n = Math.min(ciphertext.length / blockSize, maxBlocks);
  for (let i = 0; i < n; i++) {
    const p = plaintextPadded.slice(i * blockSize, (i + 1) * blockSize);
    const c = ciphertext.slice(i * blockSize, (i + 1) * blockSize);
    steps.push({
      label: `Block ${i}`,
      expression: `AES_K(${short(p)}) = ${short(c)}`,
      note: 'each block independent — same input → same output',
    });
  }
  if (ciphertext.length / blockSize > maxBlocks) {
    steps.push({ label: '…', expression: `(${ciphertext.length / blockSize - maxBlocks} more blocks)`, note: '' });
  }
  return steps;
}

export function cbcMath(
  plaintextPadded: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
  blockSize = 16,
  maxBlocks = 3
): MathStep[] {
  const steps: MathStep[] = [];
  const n = Math.min(ciphertext.length / blockSize, maxBlocks);
  let prev = iv;
  for (let i = 0; i < n; i++) {
    const p = plaintextPadded.slice(i * blockSize, (i + 1) * blockSize);
    const c = ciphertext.slice(i * blockSize, (i + 1) * blockSize);
    const prevLabel = i === 0 ? 'IV' : `C${i - 1}`;
    steps.push({
      label: `Block ${i}`,
      expression: `AES_K(P${i} ⊕ ${prevLabel}) = AES_K(${short(p)} ⊕ ${short(prev)}) = ${short(c)}`,
      note: i === 0 ? 'IV randomizes the first block' : 'each block depends on all previous blocks',
    });
    prev = c;
  }
  if (ciphertext.length / blockSize > maxBlocks) {
    steps.push({ label: '…', expression: `(${ciphertext.length / blockSize - maxBlocks} more blocks)`, note: '' });
  }
  return steps;
}

export function ctrMath(
  nonce: Uint8Array,
  plaintext: Uint8Array,
  ciphertext: Uint8Array,
  blockSize = 16,
  maxBlocks = 3
): MathStep[] {
  const steps: MathStep[] = [];
  const numBlocks = Math.ceil(plaintext.length / blockSize);
  const n = Math.min(numBlocks, maxBlocks);
  const nonceHex = hexEncode(nonce).slice(0, 16) + '…';
  for (let i = 0; i < n; i++) {
    const p = plaintext.slice(i * blockSize, (i + 1) * blockSize);
    const c = ciphertext.slice(i * blockSize, (i + 1) * blockSize);
    steps.push({
      label: `Block ${i}`,
      expression: `keystream = AES_K(${nonceHex}||${(i + 1).toString().padStart(8, '0')}); C${i} = P${i} ⊕ keystream = ${short(p)} ⊕ ks = ${short(c)}`,
      // Plain CTR has no reserved counter block — nothing in SP 800-38A sets
      // one aside. This panel's makeCounter() simply starts the 32-bit counter
      // field at 1; the note must describe that choice, not borrow GCM/CCM's
      // reason for skipping counter 0.
      note: i === 0 ? 'this panel starts the 32-bit counter field at 1' : 'each block uses the next counter value',
    });
  }
  if (numBlocks > maxBlocks) {
    steps.push({ label: '…', expression: `(${numBlocks - maxBlocks} more blocks)`, note: '' });
  }
  return steps;
}

export function ofbMath(iv: Uint8Array, stream: Uint8Array, plaintext: Uint8Array, ciphertext: Uint8Array): MathStep[] {
  return Array.from({ length: Math.ceil(plaintext.length / 16) }, (_, i) => ({
    label: `Block ${i + 1}`,
    expression: `y${i + 1} = AES_K(${short(i === 0 ? iv : stream.slice((i - 1) * 16, i * 16))}); C = ${short(plaintext.slice(i * 16, i * 16 + 16))} ⊕ ${short(stream.slice(i * 16, i * 16 + 16))} = ${short(ciphertext.slice(i * 16, i * 16 + 16))}`,
    note: 'AES output feeds the next AES input; the message never enters the chain.',
  }));
}

export function gcmMath(
  nonce: Uint8Array,
  plaintext: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array
): MathStep[] {
  const blockSize = 16;
  const nonceHex = hexEncode(nonce).slice(0, 16) + '…';
  const steps: MathStep[] = [
    {
      label: 'Step 1',
      expression: `H = AES_K(0…0)`,
      note: 'GHASH subkey from encrypting a zero block',
    },
    {
      label: 'Step 2',
      expression: `J₀ = ${nonceHex} || 00 00 00 01`,
      note: 'initial counter block (96-bit nonce path)',
    },
  ];
  const n = Math.min(Math.ceil(plaintext.length / blockSize), 2);
  for (let i = 0; i < n; i++) {
    const p = plaintext.slice(i * blockSize, (i + 1) * blockSize);
    const c = ciphertext.slice(i * blockSize, (i + 1) * blockSize);
    steps.push({
      label: `Block ${i}`,
      expression: `C${i} = P${i} ⊕ AES_K(J₀+${i + 1}) = ${short(p)} ⊕ ks = ${short(c)}`,
      note: '',
    });
  }
  steps.push({
    label: 'Tag',
    expression: `T = AES_K(J₀) ⊕ GHASH_H(AAD, C, lengths) = ${short(tag)}`,
    note: 'binds ciphertext + AAD + lengths in one tag',
  });
  return steps;
}

export function ccmMath(
  nonce: Uint8Array,
  plaintext: Uint8Array,
  ciphertext: Uint8Array,
  tagLen = 16
): MathStep[] {
  const blockSize = 16;
  const blockHex = (index: number) => hexEncode(formatCtrBlock(nonce, index));
  const steps: MathStep[] = [
    {
      label: 'Pass 1',
      expression: `T = first ${tagLen} bytes of CBC-MAC_K(B₀ || formatted AAD || padded plaintext)`,
      note: 'authenticate first',
    },
    {
      label: 'Pass 2',
      expression: `S₀ = AES_K(${blockHex(0)}); encTag = T ⊕ first ${tagLen} bytes of S₀`,
      note: 'counter block = flags byte || nonce || big-endian counter; block 0 masks the tag',
    },
  ];
  const n = Math.min(Math.ceil(plaintext.length / blockSize), 2);
  for (let i = 0; i < n; i++) {
    const p = plaintext.slice(i * blockSize, (i + 1) * blockSize);
    const c = ciphertext.slice(i * blockSize, (i + 1) * blockSize);
    steps.push({
      label: `Block ${i}`,
      expression: `C${i} = P${i} ⊕ AES_K(${blockHex(i + 1)}) = ${short(p)} ⊕ ks = ${short(c)}`,
      note: '',
    });
  }
  return steps;
}

// ─── Self-check quiz handler ────────────────────────────────────

export function mountQuizzes(): void {
  const quizzes = document.querySelectorAll<HTMLElement>('.quiz-card');
  quizzes.forEach((q) => {
    const correct = q.getAttribute('data-correct') ?? '';
    const explain = q.querySelector<HTMLElement>('.quiz-explain');
    const checkBtn = q.querySelector<HTMLButtonElement>('.quiz-check');
    const opts = q.querySelectorAll<HTMLInputElement>('input[type="radio"]');
    if (!checkBtn || !explain) return;
    explain.hidden = true;

    checkBtn.addEventListener('click', () => {
      let selected: string | null = null;
      opts.forEach((o) => {
        if (o.checked) selected = o.value;
      });
      if (selected === null) {
        explain.hidden = false;
        explain.innerHTML = '<em>Pick an answer first.</em>';
        explain.className = 'quiz-explain quiz-incorrect';
        return;
      }
      const ok = selected === correct;
      explain.hidden = false;
      explain.className = `quiz-explain ${ok ? 'quiz-correct' : 'quiz-incorrect'}`;
      const why = q.getAttribute(ok ? 'data-why-correct' : 'data-why-wrong') ?? '';
      // Same reason: `why` is a data-why-correct / data-why-wrong attribute
      // read. None of those attributes contains a tag -- checked -- only
      // entities, which getAttribute has already decoded.
      explain.replaceChildren();
      const verdict = document.createElement('strong');
      verdict.textContent = ok ? '\u2713 Correct.' : '\u2717 Not quite.';
      explain.append(verdict, ` ${why}`);
    });
  });
}

export function cfbMath(iv:Uint8Array,plaintext:Uint8Array,ciphertext:Uint8Array,s:8|128):MathStep[]{
 const size=s/8,joined=new Uint8Array(16+ciphertext.length);joined.set(iv);joined.set(ciphertext,16);
 return Array.from({length:Math.ceil(plaintext.length/size)},(_,i)=>({label:`Segment ${i+1}`,expression:`AES(${hexEncode(joined.slice(i*size,i*size+16))}) XOR ${hexEncode(plaintext.slice(i*size,(i+1)*size))} = ${hexEncode(ciphertext.slice(i*size,(i+1)*size))}`,note:'Ciphertext feeds the next register; AES output does not.'}));
}
