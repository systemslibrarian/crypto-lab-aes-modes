#!/usr/bin/env python3
"""Run your adversary against fresh AES-ECB games on your own computer and count the wins.

    python run_game.py starters/adversary.py
    python run_game.py solutions/repeated_blocks.py --trials 200

As on the page, your program receives an oracle with the method encrypt and
nothing else, and any error ends the whole run.
"""

import argparse
import asyncio
import inspect
import math
import sys
import traceback
from pathlib import Path

from labkit import helpers
from labkit.game import GUESS_MESSAGE, GameError
from oracle import create_game

SAFE_INT = 2**53 - 1
PENDING_MESSAGE = "Await every oracle.encrypt call before returning your result."


def load_program(path):
    """Compile the program once. Every game then runs it again from a fresh start."""
    source = Path(path).read_text(encoding="utf-8")
    code = compile(source, str(path), "exec")

    def instantiate():
        namespace = {"__name__": "__student__"}
        namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
        exec(code, namespace)
        adversary = namespace.get("adversary")
        if not callable(adversary):
            raise SystemExit(f"{path}: define def adversary(oracle) -> int:")
        return adversary

    return instantiate


def as_sent(value, depth=0):
    """Copy a value the way the page sends it: plain Python types and nothing else."""
    if depth > 8:
        raise GameError("Your value is nested too deeply (more than 8 levels).")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return str.__str__(value)
    if isinstance(value, int):
        number = int.__int__(value)
        if abs(number) > SAFE_INT:
            raise GameError(f"The number {number} is too large to send; send bytes instead.")
        return number
    if isinstance(value, float):
        number = float.__float__(value)
        if not math.isfinite(number):
            raise GameError("Numbers sent to the lab must be finite.")
        return number
    if isinstance(value, (bytes, bytearray, memoryview)):
        # The page sends bytes(value), which uses a subclass's own __bytes__.
        return bytes(memoryview(bytes(value)))
    if isinstance(value, (list, tuple)):
        return [as_sent(item, depth + 1) for item in list.__iter__(list(value))]
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in dict.keys(value)):
            raise GameError("Dictionary keys must be plain strings.")
        return {str.__str__(key): as_sent(item, depth + 1) for key, item in dict.items(value)}
    if inspect.iscoroutine(value):
        value.close()
        raise GameError("You passed or returned a coroutine. In an async program, write await before every oracle call.")
    raise GameError(f"The lab cannot send a value of type {type(value).__name__}. Use bytes, int, list or str.")


def open_oracle(game, awaited=False):
    """Return the oracle your program receives, and the list of errors it causes.

    The oracle has the method encrypt and nothing else. Its arguments travel as
    on the page: no argument is an empty list, one argument is itself, several
    arguments are one list. The first broken rule ends the game, even when your
    program catches the error.
    """
    errors = []
    pending = set()

    def call(*arguments):
        if not errors:
            try:
                argument = arguments[0] if len(arguments) == 1 else list(arguments)
                return bytes(game.encrypt(as_sent(argument)))
            except Exception as error:
                errors.append(error if isinstance(error, GameError) else GameError(str(error)))
        raise errors[0]

    def call_later(*arguments):
        async def complete():
            try:
                return call(*arguments)
            finally:
                pending.discard(awaitable)

        awaitable = complete()
        pending.add(awaitable)
        return awaitable

    offered = call_later if awaited else call

    class Oracle:
        __slots__ = ()

        def encrypt(self, *arguments):
            """encrypt(message) -> bytes: 16-128 bytes in whole 16-byte blocks."""
            return offered(*arguments)

        def __getattr__(self, name):
            raise AttributeError(f"The oracle has no method {name!r}. This game offers: encrypt.")

        def __setattr__(self, name, value):
            raise AttributeError("The oracle is read-only.")

        def __dir__(self):
            return ["encrypt"]

        def __repr__(self):
            return "<oracle: encrypt>"

    return Oracle(), errors, pending


def answer_as_sent(answer):
    """Turn the program's answer into the value the page would score."""
    if answer is None:
        raise GameError("adversary(oracle) finished without returning anything. End it with return 1 or return 0.")
    if answer is True or answer is False:
        return int(answer)
    if isinstance(answer, int) and not isinstance(answer, bool):
        answer = int.__int__(answer)
    if type(answer) is not int or answer not in (0, 1):
        raise GameError(GUESS_MESSAGE)
    return answer


def play(adversary, game=None):
    """Play one fresh game and return (won, hidden bit, guess)."""
    game = game if game is not None else create_game()
    awaited = inspect.iscoroutinefunction(adversary)
    oracle, errors, pending = open_oracle(game, awaited=awaited)
    try:
        answer = adversary(oracle)
        if inspect.iscoroutine(answer):  # a program that starts with "async def"
            answer = asyncio.run(answer)
    except SystemExit:
        raise GameError("Your program called exit(). Return 1 or 0 instead.") from None
    finally:
        for awaitable in tuple(pending):
            awaitable.close()
    if errors:
        raise errors[0]
    if pending:
        raise GameError(PENDING_MESSAGE)
    guess = answer_as_sent(answer)
    won = game.finish(guess)
    return won, game._bit, guess


def wilson(successes, trials):
    z = 1.959963984540054
    rate = successes / trials
    scale = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / scale
    radius = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / scale
    return max(0.0, center - radius), min(1.0, center + radius)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program", help="Python file defining adversary(oracle)")
    parser.add_argument("--trials", type=int, default=200, help="how many fresh games to play (default 200)")
    args = parser.parse_args(argv)
    if not 1 <= args.trials <= 10_000:
        raise SystemExit("--trials must be between 1 and 10000")
    instantiate = load_program(args.program)
    wins = 0
    for number in range(1, args.trials + 1):
        try:
            won, bit, guess = play(instantiate())
        except Exception as error:
            if not isinstance(error, GameError):
                traceback.print_exc()
            print(f"game {number}: error: {error}")
            print(f"The run stopped after {number - 1} completed games ({wins} wins).")
            print("As on the page, an error ends the whole run and gives no success rate. Fix the program and run again.")
            return 1
        wins += int(won)
        if args.trials <= 20:
            print(f"game {number}: {'win ' if won else 'loss'} (you returned {guess}; the hidden bit was {bit})")
    low, high = wilson(wins, args.trials)
    rate = wins / args.trials
    print(f"{wins}/{args.trials} wins; success {rate:.4f}; Wilson 95% interval {low:.4f} to {high:.4f}")
    print(f"signed advantage 2p - 1 = {2 * rate - 1:+.4f}")
    print("A sample is not a proof. The repeated-block solution predicts success 1 - 2^-129.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
