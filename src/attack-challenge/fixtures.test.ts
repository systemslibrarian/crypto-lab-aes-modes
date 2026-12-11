import { describe, expect, it } from 'vitest';
import vectors from '../../python/fixtures/vectors.json';
import { ecbEncryptBlock } from '../ecb';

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
