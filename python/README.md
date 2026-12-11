# AES Modes Challenge kit

This kit mirrors the browser’s real-versus-random AES-ECB game. It requires
Python 3.11+ and the maintained `cryptography` package; AES is not reimplemented.

```bash
python -m pip install cryptography
python run_game.py starters/adversary.py --trials 200
python run_game.py solutions/repeated_blocks.py --trials 200
python -m unittest discover -s tests
```

Write `def adversary(oracle) -> int:`. Call `oracle.encrypt(message)` with
16–128 bytes whose length is a multiple of 16. Return `1` for the real AES-ECB
world or `0` for the uniform-random-string world. Each game permits eight
queries and samples a fresh fair bit and AES-128 key. A repeated-block solution
has success `1 − 2^-129`; a finite run will normally measure 100%.

The helpers `hex`, `xor`, `blocks`, `concat`, `equal`, `complement`, and `fill`
are already in scope. The kit never writes keys, hidden bits, randomness, or
results into a share link or persistent storage.
