# AES Modes Challenge kit

This kit runs the page's Challenge game on your own computer: real AES-ECB
against random bytes. It needs Python 3.11 or newer and the `cryptography`
package, which supplies AES (the kit does not reimplement AES).

## Start here

Unzip the kit, open a terminal in the folder `aes-modes-python-kit`, and run:

```bash
python -m pip install cryptography
python run_game.py starters/adversary.py --trials 200
python run_game.py solutions/repeated_blocks.py --trials 200
python -m unittest discover -s tests
```

Write your program in a copy of `starters/adversary.py`. The solution in
`solutions/` is the worked attack from the page; try your own idea first.

## The game

- Each game draws a new hidden bit and a new secret AES-128 key. Both stay the
  same for all queries in that game.
- Bit 1, real world: every 16-byte block of every message is encrypted with
  AES-128 in ECB mode under that key. No padding is added.
- Bit 0, random world: every query gets new random bytes, as many as you sent,
  even when you send the same message again.

## Your program

Write `def adversary(oracle) -> int:`.

- `oracle.encrypt(message)` takes bytes (a list of byte values also works),
  16 to 128 bytes long, in whole 16-byte blocks. It returns bytes of the same
  length. You may call it at most 8 times in one game.
- Return `1` if you think the answers are real AES-ECB, or `0` if you think
  they are random bytes. `True` and `False` count as `1` and `0`.
- You win a game when your answer equals the hidden bit. A program that only
  guesses wins about half of the games.
- The oracle has the method `encrypt` and nothing else. Your program never
  receives the key or the hidden bit.
- A refused message, a ninth query, a wrong answer type or an error in your
  program ends the whole run, even if your program catches the error. This is
  the same rule as on the page, where it ends the batch.
- The helpers `hex`, `xor`, `blocks`, `concat`, `equal`, `complement` and
  `fill` are already in scope, as on the page.

As on the page, your program may use 4 seconds for each game. More than that
ends the whole run too.

## Results

`run_game.py` prints the wins, the success rate, its 95% Wilson interval and
the signed advantage `2p - 1`. With 20 games or fewer it also prints each
game. The repeated-block solution has success `1 - 2^-129`, so a run will
normally measure 100%.

## What is in the kit

- `run_game.py`: plays fresh games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own Python process.
- `labkit/game.py`: the game itself (the same rules and messages as the page).
- `oracle.py`: makes a fresh game.
- `starters/adversary.py`: the page's starter program.
- `solutions/repeated_blocks.py`: the page's worked attack.
- `fixtures/vectors.json`: published AES test vectors (FIPS 197 and NIST
  SP 800-38A) that the tests check.
- `tests/`: tests of the game, the oracle and `run_game.py`.

As on the page, your program runs in its own Python process. The key and the
hidden bit stay in the other process. The kit never writes keys,
hidden bits or results into a file, a share link or persistent storage.
