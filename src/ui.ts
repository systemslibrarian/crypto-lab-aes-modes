/**
 * ui.ts — Panel controller and shared utilities
 *
 * Handles tab navigation and shared helper functions
 * used across all mode modules.
 */

// ─── Hex encoding/decoding ───

export function hexEncode(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexDecode(hex: string): Uint8Array {
  const clean = hex.replace(/\s/g, '');
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

// ─── Text encoding ───

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const plaintextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });

export function textToBytes(text: string): Uint8Array {
  return encoder.encode(text);
}

export function bytesToText(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

/** Preserve a leading U+FEFF when it was entered as part of the message. */
export function plaintextBytesToText(bytes: Uint8Array): string {
  return plaintextDecoder.decode(bytes);
}

// ─── BufferSource helper (TS 5.7+ compat) ───
// WebCrypto accepts Uint8Array at runtime. These wrappers
// avoid Uint8Array<ArrayBufferLike> vs BufferSource type errors
// in algorithm param fields (iv, counter, additionalData).

/* eslint-disable @typescript-eslint/no-explicit-any */
export function aesEncrypt(
  algorithm: any,
  key: CryptoKey,
  data: Uint8Array
): Promise<ArrayBuffer> {
  return crypto.subtle.encrypt(algorithm, key, data as BufferSource);
}

export function aesDecrypt(
  algorithm: any,
  key: CryptoKey,
  data: Uint8Array
): Promise<ArrayBuffer> {
  return crypto.subtle.decrypt(algorithm, key, data as BufferSource);
}
/* eslint-enable @typescript-eslint/no-explicit-any */

// ─── PKCS#7 padding ───

export function pkcs7Pad(data: Uint8Array, blockSize: number): Uint8Array {
  const padLen = blockSize - (data.length % blockSize);
  const padded = new Uint8Array(data.length + padLen);
  padded.set(data);
  for (let i = data.length; i < padded.length; i++) {
    padded[i] = padLen;
  }
  return padded;
}

// ─── Error announcement ───

export function announceError(msg: string): void {
  const region = document.getElementById('error-region');
  if (region) {
    region.textContent = msg;
    // Clear after 5 seconds
    setTimeout(() => {
      if (region.textContent === msg) region.textContent = '';
    }, 5000);
  }
  console.error(msg);
}

// ─── Tab controller ───

export function initTabs(): void {
  const tabs = document.querySelectorAll<HTMLButtonElement>('[role="tab"]');
  const panels = document.querySelectorAll<HTMLElement>('[role="tabpanel"]');

  function activateTab(tab: HTMLButtonElement, moveFocus = true, updateHash = true): void {
    // Deactivate all
    tabs.forEach(t => {
      t.setAttribute('aria-selected', 'false');
      t.tabIndex = -1;
    });
    panels.forEach(p => {
      p.hidden = true;
    });

    // Activate selected
    tab.setAttribute('aria-selected', 'true');
    tab.tabIndex = 0;
    const panelId = tab.getAttribute('aria-controls');
    if (panelId) {
      const panel = document.getElementById(panelId);
      if (panel) panel.hidden = false;
    }

    if (updateHash && panelId) history.replaceState(null, '', `#${panelId}`);
    if (moveFocus) tab.focus();
  }

  /** Bring the panel a tab opened to just under the sticky top bar (scroll-margin-top in main.css). */
  function showPanelTop(tab: HTMLButtonElement): void {
    document.getElementById(tab.getAttribute('aria-controls') ?? '')?.scrollIntoView({ block: 'start' });
  }

  tabs.forEach(tab => {
    tab.addEventListener('click', (e) => {
      activateTab(tab);
      // A pointer click only: Enter, Space and the arrow keys (detail 0) leave the focused tab in view.
      if (e.detail > 0) showPanelTop(tab);
    });

    tab.addEventListener('keydown', (e: KeyboardEvent) => {
      const tabArr = Array.from(tabs);
      const idx = tabArr.indexOf(tab);
      let nextIdx = idx;

      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
        e.preventDefault();
        nextIdx = (idx + 1) % tabArr.length;
      } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
        e.preventDefault();
        nextIdx = (idx - 1 + tabArr.length) % tabArr.length;
      } else if (e.key === 'Home') {
        e.preventDefault();
        nextIdx = 0;
      } else if (e.key === 'End') {
        e.preventDefault();
        nextIdx = tabArr.length - 1;
      }

      if (nextIdx !== idx) {
        activateTab(tabArr[nextIdx]);
      }
    });
  });

  const fromHash = (): HTMLButtonElement | undefined => {
    let hash: string;
    try { hash = decodeURIComponent(location.hash.slice(1)); }
    catch { return undefined; }
    if (hash === 'attack-challenge' || hash === 'student-adversary' || hash === 'tab-attack-challenge') {
      hash = 'challenge';
      history.replaceState(null, '', '#challenge');
    }
    // A "Share my solution" link (#share=...) opens the Challenge tab. The
    // address keeps the fragment: the Challenge panel reads it when it mounts.
    if (hash.startsWith('share=')) hash = 'challenge';
    return Array.from(tabs).find((tab) => tab.id === hash || tab.getAttribute('aria-controls') === hash);
  };

  window.addEventListener('hashchange', () => {
    const tab = fromHash();
    if (!tab) return;
    activateTab(tab, false, false);
    // The browser looked for the target while its panel was still hidden, so go there now
    // (the Challenge callout above the strip is such a link). A #tab-… address stays at its tab.
    if (location.hash !== `#${tab.id}`) showPanelTop(tab);
  });

  // Preserve the ordinary arrival state; a classroom fragment opens its panel.
  if (tabs.length > 0) {
    activateTab(fromHash() ?? tabs[0], false, false);
  }
}
