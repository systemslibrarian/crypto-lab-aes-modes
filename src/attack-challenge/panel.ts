import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createAesAttackGame, type ChallengeBit } from './game';
import { withReading } from '../reading';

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

export const AES_PYTHON_STARTER = `def adversary(oracle) -> int:
    # Return 1 for real AES-ECB, or 0 for random strings.
    # oracle.encrypt(message) accepts 16–128 bytes in whole 16-byte blocks.
    # TODO: query the oracle and test a property the real world has.
    return 0
`;

export const AES_PYTHON_WORKED_ATTACK = `def adversary(oracle) -> int:
    # One query containing two identical 16-byte blocks.
    ciphertext = oracle.encrypt(bytes(32))
    return 1 if ciphertext[:16] == ciphertext[16:] else 0
`;

const exercise: StudentExercise<ChallengeBit> = {
  id: 'aes-ecb',
  label: 'AES-128-ECB · repeated blocks',
  description: 'Real: AES-128 encrypts each block under one private key, with no padding. Random: each query gets an independent uniform byte string of the same length.',
  inputHint: 'Send 16–128 bytes, in multiples of 16; every value must be an integer from 0 to 255. Two equal blocks need 32 bytes. At most 8 oracle queries are allowed per game.',
  apiHint: 'Define async function attack(oracle). Await oracle.encrypt(message), passing an array or Uint8Array and receiving a Uint8Array. Return the number 1 for real or 0 for random.',
  metric: { kind: 'distinguishing' },
  card: withReading('challenge', {
    construction: 'AES-128-ECB versus uniform random bytes',
    game: 'A fair bit selects real ECB under one private key or independent uniform strings of the same lengths. Return that bit.',
    budget: 'At most 8 encryption queries per game; each query is 16–128 bytes in whole blocks.',
    predict: 'Repeated-block attack: success 1 − 2⁻¹²⁹; normalized advantage 1 − 2⁻¹²⁸.',
  }),
  starter: AES_ATTACK_STARTER,
  python: {
    starter: AES_PYTHON_STARTER,
    apiHint: 'def adversary(oracle) -> int returns 1 for real AES-ECB or 0 for random strings. oracle.encrypt(message) accepts 16–128 bytes in whole 16-byte blocks and returns bytes; budget 8.',
  },
  worked: {
    title: 'ONE-QUERY REPEATED-BLOCK ATTACK',
    source: AES_WORKED_ATTACK,
    pythonSource: AES_PYTHON_WORKED_ATTACK,
    prediction: 'Theoretical success: 1 − 2⁻¹²⁹. Normalized advantage: 1 − 2⁻¹²⁸.',
    explanation: 'Two equal plaintext blocks always encrypt to equal ciphertext blocks under the same AES key. Two independent uniform 128-bit blocks match with probability 2⁻¹²⁸. With a fair hidden bit, the attack succeeds with probability (1 + 1 − 2⁻¹²⁸)/2 = 1 − 2⁻¹²⁹. A classroom sample cannot resolve that tiny shortfall from certainty. These values describe this named one-query attack. Reversing its guesses gives signed advantage −1 + 2⁻¹²⁸.',
  },
  createGame: () => createAesAttackGame(),
};

export function mountAttackChallenge(): void {
  const panel = document.getElementById('challenge');
  if (!panel) throw new Error('Missing AES Challenge panel.');
  mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Distinguish',
    level: 'Intermediate',
    goal: 'Write an ECB distinguisher in Python and measure how often it identifies the hidden world.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'Turn ECB’s repeated-block pattern into a program, a prediction, and a measured security-game result. Your program chooses what to encrypt and commits to one of two hidden worlds. The measured success shows how ECB leaks equality between blocks; it does not mean the AES block cipher itself is broken.',
    worldsLabel: 'The two worlds of the AES attack game',
    worlds: [
      { label: 'BIT 1 · REAL', title: 'One key, real AES-ECB', description: 'Every block and every query in this game use the same secret AES-128 key.' },
      { label: 'BIT 0 · RANDOM', title: 'Independent random strings', description: 'Every query gets a fresh uniform string of the matching length, including repeated messages.' },
    ],
    rules: 'Each independent game samples a fresh fair bit and private AES-128 key. The key and bit stay fixed across at most 8 queries. Return 1 for real ciphertexts or 0 for uniform random strings. There is no padding. This game is independent of the visual ECB panel: its displayed key and ciphertext are not this challenger’s secrets or responses. The real-vs-random-string contract differs from a left-or-right game, which encrypts one of two chosen messages in both worlds.',
    runtimeHint: 'Every game uses a fresh isolated execution context. The program receives oracle responses, never the private key or post-game reveal. The external limit is 4 seconds for Python and 2 seconds for the retained JavaScript mode. Any error, invalid query, timeout, or stop invalidates the preset batch; completed counts then remain diagnostic only.',
    traceHint: 'The bit is revealed after the program commits its guess. The next game has a fresh key, bit, and execution context.',
    languages: ['python', 'javascript'],
    defaultTrials: 100,
    maxTrials: 1000,
    pythonKit: { href: 'aes-modes-python-kit.zip', label: 'Download the Python kit' },
    classroom: {
      steps: [
        'Choose the input blocks and state the event that makes your program guess real.',
        'Calculate the event’s probability separately for real ECB and for independent random blocks.',
        'Derive success and signed normalized advantage under the fair hidden bit, then commit a batch size.',
        'Step one game to inspect the transcript. Run a complete batch and explain its per-world counts and interval.',
        'Reverse the returned guess and explain why the signed advantage reverses. Report every attempted batch, including failures and stops.',
      ],
      handIn: 'Export the completed experiment JSON and submit it with your probability calculation and explanation. The session history counts earlier batches with the same exact source and construction; it is not a private assessment record.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-aes-modes/blob/main/docs/attack-challenge.md', label: 'Open the AES Challenge worksheet' },
    },
    exportFilename: 'aes-ecb-attack-experiment.json',
  });
}
