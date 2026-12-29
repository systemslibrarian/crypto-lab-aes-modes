import type { StudentHints } from 'crypto-lab-hidden-bit/experiments';

/**
 * Three hints per Challenge exercise, by exercise id. The shared panel opens them
 * one at a time, above the worked solution, and only when the student asks.
 * `look` only points at something, `idea` names the property, and `outline` gives
 * the method in words. No hint is code.
 */
export const HINTS = {
  'aes-ecb': {
    look: 'AES-ECB encrypts every 16-byte block on its own, with the same key. What does that mean for two equal blocks?',
    idea: 'In the real world, equal blocks in give equal blocks out. In the random world, two blocks are almost never equal.',
    outline: 'Send one message made of two equal 16-byte blocks. Split the answer into two blocks. Return 1 if they are equal, and 0 if they are not.',
  },
} as const satisfies Readonly<Record<string, StudentHints>>;
