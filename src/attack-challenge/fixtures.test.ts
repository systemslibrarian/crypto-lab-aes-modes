import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import vectors from '../../python/fixtures/vectors.json';
import { ecbEncryptBlock } from '../ecb';
import { AES_PYTHON_STARTER, AES_PYTHON_WORKED_ATTACK } from './panel';

const bytes = (value: string): Uint8Array<ArrayBuffer> =>
  new Uint8Array(value.match(/../g)!.map((part) => Number.parseInt(part, 16)));

describe('browser AES-ECB matches the shared independent fixtures', () => {
  for (const vector of vectors) {
    it(vector.name, async () => {
      const key = await crypto.subtle.importKey('raw', bytes(vector.key), 'AES-CBC', false, ['encrypt']);
      const message = bytes(vector.message);
      const output = new Uint8Array(message.length);
      for (let offset = 0; offset < message.length; offset += 16) {
        output.set(await ecbEncryptBlock(key, message.slice(offset, offset + 16)), offset);
      }
      expect(Array.from(output)).toEqual(Array.from(bytes(vector.ciphertext)));
    });
  }
});

describe('the take-home Python kit says what the page says', () => {
  const kit = (path: string): string => readFileSync(resolve('python', path), 'utf8');

  it('ships the page starter and the page worked solution unchanged', () => {
    expect(kit('starters/adversary.py')).toBe(AES_PYTHON_STARTER);
    expect(kit('solutions/repeated_blocks.py')).toBe(AES_PYTHON_WORKED_ATTACK);
  });

  it('refuses a message or a query with the same words as the page game', () => {
    const page = readFileSync(resolve('src/attack-challenge/game.ts'), 'utf8');
    const game = kit('labkit/game.py');
    for (const text of [
      'oracle.encrypt expects bytes (in JavaScript: an array or Uint8Array).',
      'Send 16–128 bytes, in multiples of 16. This game does not add padding.',
      'Every message byte must be an integer from 0 through 255.',
      'This game permits at most 8 oracle queries.',
    ]) {
      expect(page).toContain(`'${text}'`);
      expect(game).toContain(`"${text}"`);
    }
  });
});
