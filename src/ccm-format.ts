/** RFC 3610 §2.3 counter framing, shared by encryption and the on-screen equations. */
export function nonceWidth(nonce: Uint8Array): number {
  if (nonce.length < 7 || nonce.length > 13) {
    throw new RangeError('CCM requires a 7–13-byte nonce (RFC 3610)');
  }
  return 15 - nonce.length;
}

export function requireLength(length: number, q: number): void {
  if (!Number.isSafeInteger(length) || length < 0 || BigInt(length) >= (1n << BigInt(8 * q))) {
    const maximum = (1n << BigInt(8 * q)) - 1n;
    throw new RangeError(`CCM message length must be a nonnegative safe integer of at most ${maximum} bytes for this nonce (RFC 3610)`);
  }
}

export function formatCtrBlock(nonce: Uint8Array, counter: number): Uint8Array {
  const q = nonceWidth(nonce);
  requireLength(counter, q);
  const a = new Uint8Array(16);
  a[0] = q - 1;
  a.set(nonce, 1);
  let c = counter;
  for (let i = a.length - 1; i >= a.length - q; i--) {
    a[i] = c % 256;
    c = Math.floor(c / 256);
  }
  return a;
}
