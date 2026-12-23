import { createCipheriv } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ecbEncryptBlock } from '../ecb';
import { createAesAttackGame, type ChallengeBit } from './game';

vi.mock('../ecb', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../ecb')>();
  return { ...actual, ecbEncryptBlock: vi.fn(actual.ecbEncryptBlock) };
});

function fixture(bit: ChallengeBit, key: Uint8Array, replies: readonly Uint8Array[] = []) {
  const draws: number[] = [];
  let reply = 0;
  const randomBytes = (length: number): Uint8Array => {
    draws.push(length);
    if (draws.length === 1) return new Uint8Array([bit]);
    if (draws.length === 2) return key.slice();
    return replies[reply++]?.slice() ?? new Uint8Array(length).fill(reply & 255);
  };
  return { randomBytes, draws };
}

function independentAes(key: Uint8Array, message: Uint8Array): Uint8Array {
  const cipher = createCipheriv('aes-128-ecb', key, null);
  cipher.setAutoPadding(false);
  return new Uint8Array(Buffer.concat([cipher.update(message), cipher.final()]));
}
const hex = (bytes: Uint8Array): string => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join(' ');
const bytes = (value: string): Uint8Array => Uint8Array.from(value.match(/../g)!, pair => parseInt(pair, 16));
const encrypt = async (game: Awaited<ReturnType<typeof createAesAttackGame>>, message: unknown): Promise<Uint8Array> => await game.oracles.encrypt(message) as Uint8Array;

beforeEach(() => { vi.mocked(ecbEncryptBlock).mockClear(); });

describe('AES Challenge independent checker', () => {
  it('scores all four committed guess and current-bit pairs independently', async () => {
    for (const row of [{ bit: 0, guess: 0, won: true }, { bit: 0, guess: 1, won: false }, { bit: 1, guess: 0, won: false }, { bit: 1, guess: 1, won: true }] as const) {
      const game = await createAesAttackGame(fixture(row.bit, new Uint8Array(16).fill(7)));
      const result = await game.finish(row.guess);
      expect(result.won).toBe(row.won);
      expect(result.distinguishing).toEqual({ bit: row.bit, guess: row.guess });
      expect(result.queries).toEqual([]);
    }
  });

  it('explains each result in plain words with the hidden bit and its world', async () => {
    const texts: string[] = [];
    for (const row of [{ bit: 0, guess: 0 }, { bit: 0, guess: 1 }, { bit: 1, guess: 0 }, { bit: 1, guess: 1 }] as const) {
      const result = await (await createAesAttackGame(fixture(row.bit, new Uint8Array(16).fill(9)))).finish(row.guess);
      texts.push(`${result.title} | ${result.detail}`);
    }
    expect(texts).toEqual([
      'GUESS MATCHED THE WORLD | The program returned 0; the hidden bit was 0 (random bytes).',
      'GUESS DID NOT MATCH | The program returned 1; the hidden bit was 0 (random bytes).',
      'GUESS DID NOT MATCH | The program returned 0; the hidden bit was 1 (real AES-ECB).',
      'GUESS MATCHED THE WORLD | The program returned 1; the hidden bit was 1 (real AES-ECB).',
    ]);
  });

  it('uses each fresh scheduled challenge bit instead of a fixed or cached bit', async () => {
    const schedule: ChallengeBit[] = [1, 0, 0, 1, 0, 1, 1, 0];
    const actual: number[] = [];
    for (const bit of schedule) {
      const game = await createAesAttackGame(fixture(bit, new Uint8Array(16).fill(31)));
      actual.push((await game.finish(0)).distinguishing!.bit);
    }
    expect(actual).toEqual(schedule);
  });

  it('actual unpadded adapter matches independent Node AES for every allowed block count', async () => {
    const key = bytes('000102030405060708090a0b0c0d0e0f');
    const katInput = bytes('00112233445566778899aabbccddeeff');
    const katGame = await createAesAttackGame(fixture(1, key));
    expect(await encrypt(katGame, katInput)).toEqual(bytes('69c4e0d86a7b0430d8cdb78070b4c55a'));
    for (let blocks = 1; blocks <= 8; blocks++) {
      const input = Uint8Array.from({ length: blocks * 16 }, (_, i) => (i * 19 + blocks) & 255);
      const game = await createAesAttackGame(fixture(1, key));
      const output = await encrypt(game, input);
      expect(output.length, 'no padding is added by the attack adapter').toBe(input.length);
      expect(output).toEqual(independentAes(key, input));
    }
    expect(vi.mocked(ecbEncryptBlock).mock.calls.length).toBe(37);
  });

  it('retains one private key within a game and imports fresh independent keys between games', async () => {
    const input = new Uint8Array(32).fill(17);
    const outputs: string[] = [];
    for (const value of [7, 39, 82, 201]) {
      const key = new Uint8Array(16).fill(value);
      const game = await createAesAttackGame(fixture(1, key));
      const first = await encrypt(game, input);
      const second = await encrypt(game, input);
      expect(first).toEqual(independentAes(key, input));
      expect(second).toEqual(first);
      expect((await game.finish(1)).won).toBe(true);
      outputs.push(hex(first));
    }
    expect(new Set(outputs).size).toBe(4);
    const keys = vi.mocked(ecbEncryptBlock).mock.calls.map(call => call[0]);
    expect(new Set(keys).size).toBe(4);
    expect(keys.every(key => key.extractable === false)).toBe(true);
  });

  it('random world returns a fresh scheduled string for repeated messages', async () => {
    const input = new Uint8Array(32);
    const replies = [new Uint8Array(32).fill(7), new Uint8Array(32).fill(93)];
    const scheduled = fixture(0, new Uint8Array(16).fill(5), replies);
    const game = await createAesAttackGame(scheduled);
    expect(await encrypt(game, input)).toEqual(replies[0]);
    expect(await encrypt(game, input)).toEqual(replies[1]);
    expect(scheduled.draws).toEqual([1, 16, 32, 32]);
    expect((await game.finish(0)).queries).toHaveLength(2);
  });

  it('performs real AES and fresh random-byte work equally in both worlds', async () => {
    for (const bit of [0, 1] as const) {
      vi.mocked(ecbEncryptBlock).mockClear();
      const scheduled = fixture(bit, new Uint8Array(16).fill(63));
      const game = await createAesAttackGame(scheduled);
      await encrypt(game, new Uint8Array(64));
      expect(vi.mocked(ecbEncryptBlock).mock.calls.length).toBe(4);
      expect(scheduled.draws).toEqual([1, 16, 64]);
    }
  });

  it('refuses invalid inputs before cryptographic work and makes caught violations fatal', async () => {
    const invalid: unknown[] = [[], [0], new Uint8Array(15), new Uint8Array(17), new Uint8Array(129), new Uint8Array(144), Array(16).fill(-1), Array(16).fill(256), Array(16).fill(0.5), Array(16).fill('0'), Array(16), '0000000000000000', null];
    for (const bit of [0, 1] as const) {
      for (const input of invalid) {
        vi.mocked(ecbEncryptBlock).mockClear();
        const scheduled = fixture(bit, new Uint8Array(16));
        const game = await createAesAttackGame(scheduled);
        const refusal = await encrypt(game, input).then(() => null, (cause: unknown) => cause);
        expect(refusal, 'each invalid input must be rejected').toBeInstanceOf(Error);
        expect(vi.mocked(ecbEncryptBlock).mock.calls.length).toBe(0);
        expect(scheduled.draws).toEqual([1, 16]);
        expect(() => game.finish(bit), 'catching a refused query cannot produce a scored guess').toThrow();
      }
    }
  });

  it('accepts exactly eight queries and refuses a ninth even if its error is caught', async () => {
    const game = await createAesAttackGame(fixture(1, new Uint8Array(16)));
    for (let i = 0; i < 8; i++) await encrypt(game, new Uint8Array(16));
    const refusal = await encrypt(game, new Uint8Array(16)).then(() => null, (cause: unknown) => cause);
    expect(refusal, 'the ninth query must be rejected').toBeInstanceOf(Error);
    expect((refusal as Error).message).toContain('at most 8');
    expect(() => game.finish(1)).toThrow('at most 8');
  });

  it('clones inputs responses and recorded transcripts at each boundary', async () => {
    const key = new Uint8Array(16).fill(23);
    const input = new Uint8Array(32);
    const expected = independentAes(key, input);
    const game = await createAesAttackGame(fixture(1, key));
    const pending = encrypt(game, input);
    input.fill(99);
    const response = await pending;
    expect(response).toEqual(expected);
    response.fill(17);
    const result = await game.finish(1);
    expect(result.queries[0].input).toBe(hex(new Uint8Array(32)));
    expect(result.queries[0].output).toBe(hex(expected));
  });

  it('rejects pending queries invalid guesses and scoring a game twice', async () => {
    const pendingGame = await createAesAttackGame(fixture(1, new Uint8Array(16)));
    const pending = encrypt(pendingGame, new Uint8Array(16));
    expect(() => pendingGame.finish(1)).toThrow('Await every oracle query');
    await expect(pending).rejects.toThrow();
    for (const guess of [2, -1, true, '1', undefined]) {
      const game = await createAesAttackGame(fixture(0, new Uint8Array(16)));
      expect(() => game.parseResult(guess)).toThrow('number 0 or 1');
      expect(() => game.finish(0)).toThrow();
    }
    const game = await createAesAttackGame(fixture(0, new Uint8Array(16)));
    expect((await game.finish(0)).won).toBe(true);
    expect(() => game.finish(0)).toThrow('already ended');
  });

  it('control without the repeated-block idea wins only the random-world games', async () => {
    // Two different plaintext blocks: AES is a permutation, so real ECB never
    // repeats them, and the control returns 0 in every game. It wins exactly
    // the games whose hidden bit is 0, which is half of them on average.
    const different = Uint8Array.from({ length: 32 }, (_, i) => i);
    const schedule: ChallengeBit[] = [1, 0, 1, 1, 0, 0, 1, 0];
    const results: boolean[] = [];
    for (const bit of schedule) {
      const game = await createAesAttackGame(fixture(bit, new Uint8Array(16).fill(bit + 40), [Uint8Array.from({ length: 32 }, (_, i) => 255 - i)]));
      const c = await encrypt(game, different);
      const guess: ChallengeBit = c.slice(0, 16).every((byte, index) => byte === c[index + 16]) ? 1 : 0;
      expect(guess).toBe(0);
      results.push((await game.finish(guess)).won);
    }
    expect(results).toEqual(schedule.map((bit) => bit === 0));
  });

  it('independent reference and inverse rules score both worlds including accidental equality', async () => {
    const different = Uint8Array.from({ length: 32 }, (_, i) => i < 16 ? 7 : 9);
    const equal = new Uint8Array(32).fill(7);
    for (const row of [{ bit: 1, fake: different, goodWins: true }, { bit: 0, fake: different, goodWins: true }, { bit: 0, fake: equal, goodWins: false }] as const) {
      for (const invert of [false, true]) {
        const game = await createAesAttackGame(fixture(row.bit, new Uint8Array(16).fill(51), [row.fake]));
        const c = await encrypt(game, new Uint8Array(32));
        const guess: ChallengeBit = c.slice(0, 16).every((byte, index) => byte === c[index + 16]) ? 1 : 0;
        expect((await game.finish(invert ? (1 - guess) as ChallengeBit : guess)).won).toBe(invert ? !row.goodWins : row.goodWins);
      }
    }
  });
});
