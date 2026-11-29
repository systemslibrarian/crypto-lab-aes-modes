import { describe, expect, it } from 'vitest';

import { analyzeGridBlocks } from './compare';
import { ghashInputBlockCount } from './gcm';

describe('student-accuracy boundaries', () => {
  it.each([
    [0, 0, 1],
    [0, 1, 2],
    [16, 16, 3],
    [17, 17, 5],
  ])('counts padded AAD, padded ciphertext, and the final GHASH length block', (aad, ciphertext, expected) => {
    expect(ghashInputBlockCount(aad, ciphertext)).toBe(expected);
  });

  it('does not turn a partial ciphertext chunk into a repeated complete block', () => {
    const result = analyzeGridBlocks(new Uint8Array(17));
    expect(result.blocks).toEqual([
      { hex: '00000000000000000000000000000000', complete: true },
      { hex: '00', complete: false },
    ]);
    expect(result.duplicates.size).toBe(0);
  });

  it('still detects genuinely repeated complete blocks', () => {
    const result = analyzeGridBlocks(new Uint8Array(32));
    expect(result.duplicates.get('00000000000000000000000000000000')).toEqual([0, 1]);
  });
});
