import { describe, expect, it, vi } from 'vitest';
import { ecbEncryptBlock } from '../ecb';
import { createAesAttackGame, type ChallengeBit } from './game';

// Test-only primitive injection: the real branch now produces fresh uniform
// blocks as well. The actual game, validation, accounting and branch selection
// stay in use. No null-control construction is exposed by the application.
vi.mock('../ecb', () => ({
  ecbEncryptBlock: vi.fn(async (_key: CryptoKey, block: Uint8Array) =>
    crypto.getRandomValues(new Uint8Array(block.length))),
}));

type Game = Awaited<ReturnType<typeof createAesAttackGame>>;
type Oracle = Game['oracles'];

async function nullGame(bit: ChallengeBit): Promise<Game> {
  let draws = 0;
  return createAesAttackGame({
    randomBytes(length) {
      const bytes = crypto.getRandomValues(new Uint8Array(length));
      if (draws++ === 0) bytes[0] = bit;
      return bytes;
    },
  });
}

function responseMetadata(value: unknown) {
  // Deliberately tolerate a wrong representation so the owning assertion,
  // rather than a TypeError inside the probe, diagnoses a contract difference.
  const response = value as {
    constructor?: unknown;
    length?: number;
    byteLength?: number;
    byteOffset?: number;
    buffer?: { constructor?: unknown; byteLength?: number };
  };
  return {
    constructor: response?.constructor,
    type: typeof value,
    tag: Object.prototype.toString.call(value),
    isUint8Array: value instanceof Uint8Array,
    isArray: Array.isArray(value),
    length: response?.length,
    byteLength: response?.byteLength,
    bufferConstructor: response?.buffer?.constructor,
    bufferByteLength: response?.buffer?.byteLength,
    byteOffset: response?.byteOffset,
    keys: Object.keys(value ?? {}),
  };
}

// This same oracle-only probing program runs in both worlds. It never reads a
// game reveal or private state, and compares metadata rather than random bytes.
async function probeReplies(oracle: Oracle) {
  const observations = [];
  for (let blocks = 1; blocks <= 8; blocks++) {
    observations.push(responseMetadata(await oracle.encrypt(new Uint8Array(blocks * 16))));
  }
  return observations;
}

function failureMetadata(cause: unknown) {
  const error = cause as { constructor?: unknown; name?: string; message?: string };
  return {
    rejected: true,
    constructor: error?.constructor,
    name: error?.name,
    message: error?.message,
  };
}

async function probeRefusal(oracle: Oracle, input: unknown, validQueries = 0) {
  for (let i = 0; i < validQueries; i++) await oracle.encrypt(new Uint8Array(16));
  const rejected = await oracle.encrypt(input).then(
    () => ({ rejected: false }), failureMetadata);
  const sticky = await oracle.encrypt(new Uint8Array(16)).then(
    () => ({ rejected: false }), failureMetadata);
  return { rejected, sticky };
}

describe('AES null-control observable contract', () => {
  it('null control exposes identical response types lengths buffers offsets and own keys in both worlds', async () => {
    vi.mocked(ecbEncryptBlock).mockClear();
    const randomWorld = await nullGame(0);
    const realWorld = await nullGame(1);
    const random = await probeReplies(randomWorld.oracles);
    const real = await probeReplies(realWorld.oracles);
    expect(random, 'the same probing program must observe the same response metadata').toEqual(real);
    const expected = Array.from({ length: 8 }, (_, index) => {
      const length = (index + 1) * 16;
      return {
        constructor: Uint8Array,
        type: 'object',
        tag: '[object Uint8Array]',
        isUint8Array: true,
        isArray: false,
        length,
        byteLength: length,
        bufferConstructor: ArrayBuffer,
        bufferByteLength: length,
        byteOffset: 0,
        keys: Array.from({ length }, (_value, i) => String(i)),
      };
    });
    expect(real, 'the shared contract is a fresh exact-length Uint8Array').toEqual(expected);
    expect(vi.mocked(ecbEncryptBlock).mock.calls).toHaveLength(72);
    randomWorld.dispose?.();
    realWorld.dispose?.();
  });

  it('null control exposes identical exact invalid-input and ninth-query error types and messages in both worlds', async () => {
    const typeMessage = 'oracle.encrypt expects bytes (in JavaScript: an array or Uint8Array).';
    const lengthMessage = 'Send 16–128 bytes, in multiples of 16. This game does not add padding.';
    const byteMessage = 'Every message byte must be an integer from 0 through 255.';
    const cases: Array<{ label: string; input: unknown; message: string; validQueries?: number }> = [
      ...[null, undefined, true, 0, '0000000000000000', {}, new ArrayBuffer(16), new Uint16Array(16), new DataView(new ArrayBuffer(16))]
        .map((input, index) => ({ label: `wrong input type ${index}`, input, message: typeMessage })),
      ...[[], [0], new Uint8Array(15), new Uint8Array(17), new Uint8Array(129), new Uint8Array(144)]
        .map((input, index) => ({ label: `invalid length ${index}`, input, message: lengthMessage })),
      ...[-1, 256, 0.5, NaN, Infinity, '0', true, 0n, Symbol('byte')]
        .map((value, index) => ({ label: `invalid byte ${index}`, input: Array(16).fill(value), message: byteMessage })),
      { label: 'sparse array', input: Array(16), message: byteMessage },
      { label: 'ninth query', input: new Uint8Array(16), validQueries: 8, message: 'This game permits at most 8 oracle queries.' },
    ];
    for (const row of cases) {
      const randomWorld = await nullGame(0);
      const realWorld = await nullGame(1);
      const random = await probeRefusal(randomWorld.oracles, row.input, row.validQueries);
      const real = await probeRefusal(realWorld.oracles, row.input, row.validQueries);
      expect(random, `${row.label}: the same program must observe the same refusal`).toEqual(real);
      const expected = { rejected: true, constructor: Error, name: 'Error', message: row.message };
      expect(real, `${row.label}: exact error type and text, including the sticky refusal`).toEqual({ rejected: expected, sticky: expected });
      randomWorld.dispose?.();
      realWorld.dispose?.();
    }
  });
});
