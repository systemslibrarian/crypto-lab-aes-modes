import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createAesAttackGame, type ChallengeBit } from './game';
import { HINTS } from './hints';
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
    # Send one message made of two equal 16-byte blocks (32 zero bytes).
    ciphertext = oracle.encrypt(bytes(32))
    # ECB encrypts each block on its own with the same key, so equal plaintext
    # blocks always give equal ciphertext blocks. Two random 16-byte blocks are
    # equal only with probability 2^-128.
    return 1 if ciphertext[:16] == ciphertext[16:] else 0
`;

const exercise: StudentExercise<ChallengeBit> = {
  id: 'aes-ecb',
  label: 'AES-128-ECB · repeated blocks',
  description: 'Real world: AES-128 encrypts each 16-byte block with the same secret key, with no padding. Random world: each query gets new random bytes of the same length.',
  inputHint: 'Send 16–128 bytes, in multiples of 16; every value must be an integer from 0 to 255. At most 8 oracle queries are allowed per game.',
  apiHint: 'Define async function attack(oracle). Await oracle.encrypt(message), passing an array or Uint8Array and receiving a Uint8Array. Return the number 1 for real or 0 for random.',
  metric: {
    kind: 'distinguishing',
    explanation: 'Success rate is wins ÷ completed games. A program that only guesses wins about half of the games. The signed advantage is 2 × success rate − 1: near 0 for guessing, near 1 when your program tells the two worlds apart, and below 0 when it mixes up 1 and 0. A result in this classroom game is about the ECB mode, not about the AES block cipher.',
  },
  card: withReading('challenge', {
    construction: 'AES-128-ECB versus random bytes',
    game: 'A hidden fair bit chooses the world: 1 means real AES-ECB under one secret key, 0 means new random bytes for every query. Return your guess of that bit.',
    budget: 'At most 8 encryption queries per game; each query is 16–128 bytes in whole blocks.',
    predict: 'Which property do real ECB answers always have, and how often do random bytes have it by chance? Use these two numbers to predict your success rate.',
  }),
  starter: AES_ATTACK_STARTER,
  python: {
    starter: AES_PYTHON_STARTER,
    apiHint: 'Write def adversary(oracle) -> int. oracle.encrypt(message) takes bytes (16–128 bytes, whole 16-byte blocks) and returns bytes of the same length. Call it at most 8 times. Return 1 for real AES-ECB or 0 for random bytes.',
  },
  worked: {
    title: 'ONE-QUERY REPEATED-BLOCK ATTACK',
    source: AES_WORKED_ATTACK,
    pythonSource: AES_PYTHON_WORKED_ATTACK,
    prediction: 'Theoretical success: 1 − 2⁻¹²⁹. Signed advantage: 1 − 2⁻¹²⁸.',
    explanation: 'ECB encrypts each 16-byte block on its own with the same key, so two equal plaintext blocks always give two equal ciphertext blocks. Two independent random 16-byte blocks are equal only with probability 2⁻¹²⁸. With a fair hidden bit, this one-query attack succeeds with probability (1 + 1 − 2⁻¹²⁸)/2 = 1 − 2⁻¹²⁹, so its signed advantage is 1 − 2⁻¹²⁸. No classroom sample can show this tiny gap from 100%. If you swap its answers, the signed advantage becomes −1 + 2⁻¹²⁸. CTR with a counter that is never reused always gives different ciphertext blocks for equal plaintext blocks, and CBC with a random IV almost always does, so this test no longer works there.',
  },
  hints: HINTS['aes-ecb'],
  createGame: () => createAesAttackGame(),
};

export function mountAttackChallenge(): void {
  const panel = document.getElementById('challenge');
  if (!panel) throw new Error('Missing AES Challenge panel.');
  mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Distinguish',
    level: 'Intermediate',
    goal: 'Write a Python program that tells real AES-ECB output apart from random bytes, and measure how often it is right.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'In each game a hidden bit decides what the oracle does: it encrypts your messages with AES-ECB, or it answers with random bytes. Your program chooses the messages, looks at the answers and guesses the bit. A high success rate shows that ECB reveals when two blocks are equal. It does not mean that the AES block cipher itself is broken.',
    worldsLabel: 'The two worlds of the AES attack game',
    worlds: [
      { label: 'BIT 1 · REAL', title: 'One key, real AES-ECB', description: 'Every block of every query in this game is encrypted with the same secret AES-128 key.' },
      { label: 'BIT 0 · RANDOM', title: 'Independent random strings', description: 'Every query gets new random bytes, as many as you sent, even when you send the same message again.' },
    ],
    rules: 'Each game draws a new hidden bit and a new secret AES-128 key. Both stay the same for all queries in that game. You may make at most 8 queries. Each message must be 16 to 128 bytes long, a whole number of 16-byte blocks; the game adds no padding. Return 1 if you think the answers are real AES-ECB, or 0 if you think they are random bytes. You win a game when your answer equals the hidden bit, so a program that only guesses wins about half of the games. This game has its own key: the key and ciphertext in the ECB tab are not used here.',
    runtimeHint: 'Each game runs your program again from the start. Your program sees only the oracle’s answers, never the key or the hidden bit. One game may take at most 4 seconds in Python, or 2 seconds in JavaScript. An error, a refused query, a timeout or Stop ends the whole batch: the games finished so far are still counted, but no success rate is given.',
    traceHint: 'The hidden bit is shown only after your program has returned its guess. The next game has a new key and a new hidden bit.',
    languages: ['python', 'javascript'],
    defaultTrials: 100,
    maxTrials: 1000,
    pythonKit: { href: 'aes-modes-python-kit.zip', label: 'Download the Python kit' },
    classroom: {
      steps: [
        'Choose the message you will send. Write down the event (what you check in the answers) that makes your program return 1.',
        'Calculate the probability of that event in the real world and in the random world.',
        'From these two numbers, work out the success rate and the signed advantage 2 × success rate − 1. Choose the batch size before you run.',
        'Use Step one to look at the query and answer of one game. Then run a full batch and explain the counts for each world and the interval.',
        'Swap your program’s answers (1 and 0) and explain why the signed advantage changes sign. Report every batch you started, also the failed and stopped ones.',
      ],
      handIn: 'After a completed batch, export the experiment JSON and hand it in with your calculation and explanation. The batch history counts only this browser session; it is not a private test record.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-aes-modes/blob/main/docs/attack-challenge.md', label: 'Open the AES Challenge worksheet' },
    },
    exportFilename: 'aes-ecb-attack-experiment.json',
  });
}
