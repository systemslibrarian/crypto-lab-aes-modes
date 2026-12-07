import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createAesAttackGame, type ChallengeBit } from './game';

export const AES_ATTACK_STARTER = `async function attack(oracle) {
  // Return 1 for real AES-ECB, or 0 for random strings.
  // TODO: inspect await oracle.encrypt(message).
  // This starter guesses without making an oracle query.
  return crypto.getRandomValues(new Uint8Array(1))[0] & 1;
}`;

export const AES_WORKED_ATTACK = `async function attack(oracle) {
  // One query containing two identical 16-byte blocks.
  const c = await oracle.encrypt(new Uint8Array(32));
  const equal = c.slice(0, 16).every((byte, i) => byte === c[i + 16]);
  return equal ? 1 : 0;
}`;

const exercise: StudentExercise<ChallengeBit> = {
  id: 'aes-ecb',
  label: 'AES-128-ECB · repeated blocks',
  description: 'Real: AES-128 encrypts each block under one private key, with no padding. Random: each query gets an independent uniform byte string of the same length.',
  inputHint: 'Send 16–128 bytes, in multiples of 16; every value must be an integer from 0 to 255. Two equal blocks need 32 bytes. At most 8 oracle queries are allowed per game.',
  apiHint: 'Define async function attack(oracle). Await oracle.encrypt(message), passing an array or Uint8Array and receiving a Uint8Array. Return the number 1 for real or 0 for random.',
  metric: { kind: 'distinguishing' },
  starter: AES_ATTACK_STARTER,
  worked: {
    title: 'ONE-QUERY REPEATED-BLOCK ATTACK',
    source: AES_WORKED_ATTACK,
    prediction: 'Theoretical success: 1 − 2⁻¹²⁹. Normalized advantage: 1 − 2⁻¹²⁸.',
    explanation: 'Two equal plaintext blocks always encrypt to equal ciphertext blocks under the same AES key. Two independent uniform 128-bit blocks match with probability 2⁻¹²⁸. With a fair hidden bit, the attack succeeds with probability (1 + 1 − 2⁻¹²⁸)/2 = 1 − 2⁻¹²⁹. A classroom sample cannot resolve that tiny shortfall from certainty. These values describe this named one-query attack. Reversing its guesses gives signed advantage −1 + 2⁻¹²⁸.',
  },
  createGame: () => createAesAttackGame(),
};

export function mountAttackChallenge(): void {
  const panel = document.getElementById('attack-challenge');
  if (!panel) throw new Error('Missing AES Attack Challenge panel.');
  mountStudentWorkspace(panel, {
    exercises: [exercise],
    heading: 'Attack Challenge: write an ECB distinguisher',
    kicker: 'REAL-VS-RANDOM-STRING (IND$-CPA)',
    intro: 'Turn ECB’s repeated-block pattern into a program, a prediction, and a measured security-game result.',
    worldsLabel: 'The two worlds of the AES attack game',
    worlds: [
      { label: 'BIT 1 · REAL', title: 'One key, real AES-ECB', description: 'Every block and every query in this game use the same secret AES-128 key.' },
      { label: 'BIT 0 · RANDOM', title: 'Independent random strings', description: 'Every query gets a fresh uniform string of the matching length, including repeated messages.' },
    ],
    rules: 'Each independent game samples a fresh fair bit and private AES-128 key. The key and bit stay fixed across at most 8 queries. Return 1 for real ciphertexts or 0 for uniform random strings. There is no padding. This game is independent of the visual ECB panel: its displayed key and ciphertext are not this challenger’s secrets or responses. The real-vs-random-string contract differs from a left-or-right game, which encrypts one of two chosen messages in both worlds.',
    runtimeHint: 'Every game creates a fresh isolated iframe and worker. The program receives oracle responses, never the private key or post-game reveal. A 2-second runtime limit ends unfinished games. Any error, invalid query, timeout, or stop invalidates the preset batch; completed counts then remain diagnostic only.',
    traceHint: 'The bit is revealed after the program commits its guess. The next game has a fresh key, bit, and execution context.',
    classroom: {
      steps: [
        'Choose the input blocks and state the event that makes your program guess real.',
        'Calculate the event’s probability separately for real ECB and for independent random blocks.',
        'Derive success and signed normalized advantage under the fair hidden bit, then commit a batch size.',
        'Step one game to inspect the transcript. Run a complete batch and explain its per-world counts and interval.',
        'Reverse the returned guess and explain why the signed advantage reverses. Report every attempted batch, including failures and stops.',
      ],
      handIn: 'Export the completed experiment JSON and submit it with your probability calculation and explanation. The session history counts earlier batches with the same exact source and construction; it is not a private assessment record.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-aes-modes/blob/main/docs/attack-challenge.md', label: 'Open the AES Attack Challenge worksheet' },
    },
    exportFilename: 'aes-ecb-attack-experiment.json',
  });
}
