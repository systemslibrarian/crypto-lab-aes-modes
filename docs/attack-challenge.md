# AES Challenge worksheet

Open the **[Challenge tab](https://systemslibrarian.github.io/crypto-lab-aes-modes/#challenge)**. Write an adversary, predict its probability of success, and compare the prediction with independent games. Python is selected by default; the original JavaScript form remains available from the permitted language toggle. Start with your own construction before opening the public worked answer.

## The exact game

This is the real-vs-random-string (IND$-CPA) experiment described in the tab. Each game samples a fresh, fair bit `b` and a fresh private 128-bit AES key. They stay fixed until the program commits a guess.

| Property | Contract |
| --- | --- |
| Real world, `b = 1` | Each block is encrypted with AES-128 under the same key, in ECB mode. There is no padding. |
| Random world, `b = 0` | Each query receives a fresh independent uniform byte string of the matching length, including when a message is repeated. |
| Input | Python `bytes` (or a list of byte values) containing 16–128 bytes, with length a multiple of 16. The retained JavaScript mode accepts an integer array or `Uint8Array` under the same bounds. |
| Oracle | Python calls `oracle.encrypt(message)` synchronously and receives `bytes`. JavaScript calls `await oracle.encrypt(message)` and receives a `Uint8Array`. |
| Query budget | At most eight valid calls per game. |
| Final result | `adversary(oracle) -> int` returns the integer `1` for real ciphertexts or `0` for random strings. The JavaScript form returns the same two numeric values. |
| Trial independence | Each game has a fresh key and bit, and runs the program again from the start (see section 2). |
| Reveal | The transcript and hidden bit appear only after the program returns its guess. The program never receives the reveal or the private key. |

The key displayed in the visual ECB panel belongs to a separate demonstration. Changing that panel's key, message, or mode does not choose this challenger's key or hidden bit. The challenge does not use the padded `ecbEncrypt` message helper: its adapter calls the lab's existing `ecbEncryptBlock` for each complete block.

Input validation and the query limit are applied before the world selects a response. For every valid query, both worlds perform the real AES computation and sample a fresh random string; the bit selects between the two completed strings. This avoids the direct implementation error of doing AES work in only one world. It is not a browser timing-security claim.

## 1. State an event before writing the attack

Choose a message containing two equal 16-byte blocks. Call the event that the two ciphertext blocks are equal `E`.

Answer separately:

1. In the real world, what does deterministic encryption under one fixed key imply about `E`?
2. In the random world, after the first 128-bit block is fixed, how many of the possible second blocks equal it?
3. If the program guesses real on `E` and random otherwise, when does it make a mistake?

The worksheet's worked calculation is below. Write your own prediction first if you want to use this as a practice problem.

## 2. Implement and inspect one game

Python is selected by default. The editor expects this executable entry point:

```python
def adversary(oracle) -> int:
    # Return 1 for real AES-ECB, or 0 for random strings.
    # oracle.encrypt(message) accepts 16–128 bytes in whole 16-byte blocks.
    # TODO: query the oracle and test a property the real world has.
    return 0
```

The starter deliberately contains no attack logic. The permitted JavaScript toggle retains the original `async function attack(oracle)` entry point for this reference lab; it implements the same game and must await each oracle call.

Use **Step one game** to inspect one committed guess and its transcript. A step is a debugging run, not a batch estimate. The world is revealed after the return; using the next game's fresh key and bit prevents the previous reveal from answering the next challenge.

Every game runs the program again from the start. A Python game gets a fresh namespace in an isolated worker; that worker is reused between games because Python takes seconds to start, and it is restarted after an error or a timeout. A JavaScript game gets a new isolated worker. The deadline is enforced from outside the program: four seconds for Python and two seconds for JavaScript. The runtime supplies only the game's declared oracle. It is a public practice environment, with visible reference answers and source, rather than a private assessment boundary.

## 3. Work out the exact probability

For the one-query rule “return 1 exactly when the two blocks match,” the real-world conditional success is 1. The random blocks match with probability `2⁻¹²⁸`, so random-world conditional success is `1 − 2⁻¹²⁸`.

Since the hidden bit is fair:

```text
p = Pr[guess = b]
  = (1/2)·1 + (1/2)·(1 − 2⁻¹²⁸)
  = 1 − 2⁻¹²⁹

signed normalized advantage = 2p − 1 = 1 − 2⁻¹²⁸
```

This formula concerns the named one-query attack. An observed 100% success rate does not make the theoretical probability exactly 1; a classroom-sized sample cannot resolve this tiny shortfall. Reverse the two returned guesses and the success becomes `2⁻¹²⁹`, giving signed normalized advantage `−1 + 2⁻¹²⁸`. A negative sign describes the chosen decision rule; flipping it yields the corresponding positive advantage.

For a useful control, return a constant bit without making a query. Under a fair hidden bit, its theoretical success is 1/2 and its theoretical signed normalized advantage is zero. An unbalanced finite sample can still have a nonzero measured value.

## 4. Commit a batch and interpret the result

The workspace defaults to 100 games and permits preset batches from 10 through 1,000 games. Enter an optional prediction, choose the batch size, and run the full batch. A completed batch reports its wins, losses, success estimate, signed normalized advantage `2p̂ − 1`, and a 95% Wilson interval. The interval describes uncertainty in a fixed experiment; it is not a proof of a security definition.

The per-world table displays all four counts, with the number of real and random games as explicit denominators. It also reports the signed conditional difference:

```text
Pr̂[guess = 1 | b = 1] − Pr̂[guess = 1 | b = 0]
```

At the population level with a fair bit, that difference equals `2p − 1`. In a finite sample, the number of real games need not equal the number of random games. The two displayed estimates can therefore differ: the conditional difference gives each observed world its own denominator, while the overall success estimate weights worlds by their observed counts. If either world has no observations, the conditional difference is undefined, and the display says so.

Do not keep running until a favorable interval appears. The session history counts attempted, completed, failed, and stopped batches for the same exact source and construction. Editing and restoring the exact source returns to its earlier history. A new source string, including a whitespace edit, has a different history; reloading the page starts a new session. This is a local practice aid, not a complete record of every attempt. Report the attempts you made rather than selecting only your best result.

## 5. Explain why failed batches are invalid

The experiment uses **rule (b): any code error, invalid query, timeout, or cancellation invalidates the whole preset batch**. It stops at that point. Completed counts remain diagnostic, but the workspace does not issue a success estimate, confidence interval, or completed-experiment export for the incomplete batch. Catching an oracle error inside the program does not restore a valid game. Invalid bytes are not silently truncated, a ninth query is not accepted, and an invalid final guess is not counted as a loss or discarded as though it never happened.

Consider a program that queries two equal blocks, throws when the answers match, and otherwise returns 0. It tends to finish only in the random world, where its answer is correct. Suppose a preset batch of 1,000 games encounters 20 random games and then a real game: the raw diagnostic record contains 20 completed games and 20 wins, followed by an error on attempted game 21. Interpreting that selected subset as 100% success would be wrong. The entire preset batch is invalid, and the remaining 979 games were never run.

Explain why treating the errored games as silently omitted observations would allow a program to manufacture impressive results without providing a valid total guessing algorithm.

## Suggested hand-in

Submit the completed experiment JSON together with your written derivation and answers. The export contains the current source, construction and settings, counts, per-world data, session batch history for that source, and the last post-game trace. Editing source or settings retires the old result and disables its export until a new game or batch is completed. A stepped game can be exported for debugging, but it does not supply a batch estimate.

Include:

1. Your chosen input and decision event, with its probability in each world.
2. The exact success and signed normalized advantage of your decision rule.
3. The preset batch size, your prediction, and every attempt you made.
4. The observed counts and an explanation of the two empirical advantage calculations.
5. The inverted attack's behavior, a constant-guess control, and the selective-abstention example.

## Implementation and verification

The shared editor, runtime, batch controller, reading renderer, and presentation are imported from shared release `2026.12.10.1` in the canonical `crypto-lab-hidden-bit/experiments` package, pinned at `b70969fc88ded0ca8c983a9d1874f720072fbbd8`. The AES challenger remains in this repository, in `src/attack-challenge/game.ts`. The package's source and installation contract are documented [in Hidden Bit](https://github.com/systemslibrarian/crypto-lab-hidden-bit/blob/b70969fc88ded0ca8c983a9d1874f720072fbbd8/docs/shared-package.md).

The adapter is checked against independent Node AES-ECB for all allowed block counts, and an exact AES vector is checked through the production browser UI. Deterministic schedules exercise both worlds and all four committed guess/bit pairs. Required challenger mutations deliberately invert scoring, reuse keys or random replies, skip branch work, append an extra block, loosen bounds, or forget earlier errors. A mutation is killed only when it builds and its own named assertion fails, followed by exact restoration and the same assertion passing again.

The test-only null control replaces the AES block primitive with fresh uniform output, leaving the actual game and response path in place. The same oracle-only probe then compares both worlds' response constructors, types, lengths, backing-buffer lengths, byte offsets, and own keys. A second probe checks the exact error type and message for every tested invalid input and the ninth query. These checks catch accidental world labels carried by representation or error handling even when the bytes themselves are uniformly random. Two source mutations introduce precisely those faults and must fail their named assertions. This is a check of the tested observable contract, not a browser timing-security claim.

This first challenge implements one fixed AES-ECB exercise. Authoring arbitrary instructor constructions and adding challenges for the other modes are separate extensions.

## Recorded challenger checks

[The challenger mutation evidence](evidence/attack-challenger-mutations.json) records each named test and actual failing assertion, successful mutant builds, exact source restoration, and passing restored tests. Ordinary CI repeats the sweep before deployment and retains its new evidence.
