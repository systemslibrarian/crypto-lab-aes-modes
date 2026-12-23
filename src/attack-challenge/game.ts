import type { StudentGame, StudentOutcome } from 'crypto-lab-hidden-bit/experiments';
import { ecbEncryptBlock } from '../ecb';

export type ChallengeBit = 0 | 1;
type EntropySource = (length: number) => Uint8Array;
export const ATTACK_QUERY_LIMIT = 8;

interface QueryRecord { input: number[]; output: number[] }

/** Tests may schedule entropy; the mounted exercise always uses browser entropy. */
export interface AesAttackOptions { readonly randomBytes?: EntropySource }

function messageBytes(value: unknown): Uint8Array {
  if (!(value instanceof Uint8Array) && !Array.isArray(value)) throw new Error('oracle.encrypt expects bytes (in JavaScript: an array or Uint8Array).');
  if (value.length < 16 || value.length > 128 || value.length % 16 !== 0) {
    throw new Error('Send 16–128 bytes, in multiples of 16. This game does not add padding.');
  }
  const bytes = new Uint8Array(value.length);
  for (let i = 0; i < value.length; i++) {
    const byte: unknown = value[i];
    if (typeof byte !== 'number' || !Number.isInteger(byte) || byte < 0 || byte > 255) {
      throw new Error('Every message byte must be an integer from 0 through 255.');
    }
    bytes[i] = byte;
  }
  return bytes;
}

const hex = (bytes: readonly number[]): string => bytes.map((byte) => byte.toString(16).padStart(2, '0')).join(' ');

/**
 * A private real-vs-random-string game, independent of every visual mode panel.
 * Each valid query performs real AES work and samples fresh uniform bytes in
 * both worlds. The hidden bit selects only which finished byte string returns.
 */
export async function createAesAttackGame(options: AesAttackOptions = {}): Promise<StudentGame<ChallengeBit>> {
  const entropy = options.randomBytes ?? ((length) => crypto.getRandomValues(new Uint8Array(length)));
  const random = (length: number): Uint8Array => {
    const bytes = entropy(length);
    if (!(bytes instanceof Uint8Array) || bytes.length !== length) throw new Error('The classroom entropy source returned an invalid byte string.');
    return bytes.slice();
  };
  const bit = (random(1)[0] & 1) as ChallengeBit;
  const rawKey = random(16);
  const key = await crypto.subtle.importKey('raw', rawKey as BufferSource, 'AES-CBC', false, ['encrypt']);
  rawKey.fill(0);
  const queries: QueryRecord[] = [];
  let used = 0;
  let pending = 0;
  let closed = false;
  let failure: Error | undefined;
  let queue = Promise.resolve();

  const fail = (cause: unknown): Error => {
    failure ??= cause instanceof Error ? cause : new Error('The classroom game failed.');
    return failure;
  };
  const available = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error('This game has already ended.');
  };
  const parseResult = (raw: unknown): ChallengeBit => {
    available();
    if (raw !== 0 && raw !== 1) throw fail(new Error('attack(oracle) must return the number 0 or 1.'));
    return raw;
  };

  const encrypt = async (value: unknown): Promise<Uint8Array> => {
    let input: Uint8Array;
    try {
      available();
      input = messageBytes(value);
      if (used >= ATTACK_QUERY_LIMIT) throw new Error('This game permits at most 8 oracle queries.');
      used += 1;
    } catch (cause) { throw fail(cause); }
    pending += 1;
    const operation = queue.then(async () => {
      available();
      const real = new Uint8Array(input.length);
      for (let offset = 0; offset < input.length; offset += 16) {
        real.set(await ecbEncryptBlock(key, input.slice(offset, offset + 16)), offset);
      }
      const fake = random(input.length);
      available();
      const output = bit === 1 ? real : fake;
      queries.push({ input: Array.from(input), output: Array.from(output) });
      return output.slice();
    }).catch((cause: unknown) => { throw fail(cause); }).finally(() => { pending -= 1; });
    queue = operation.then(() => undefined, () => undefined);
    return operation;
  };

  return {
    oracles: { encrypt },
    parseResult,
    finish(answer): StudentOutcome {
      available();
      const guess = parseResult(answer);
      if (pending !== 0) throw fail(new Error('Await every oracle query before returning your guess.'));
      closed = true;
      const won = guess === bit;
      return {
        won,
        title: won ? 'GUESS MATCHED THE WORLD' : 'GUESS DID NOT MATCH',
        detail: `The program returned ${guess}; the hidden bit was ${bit} (${bit === 1 ? 'real AES-ECB' : 'random bytes'}).`,
        distinguishing: { bit, guess },
        queries: queries.map((entry) => ({ input: hex(entry.input), output: hex(entry.output) })),
        record: { exercise: 'aes-ecb', bit, guess, won, queries: queries.map((entry) => ({ input: entry.input.slice(), output: entry.output.slice() })) },
      };
    },
    dispose(): void { closed = true; },
  };
}
