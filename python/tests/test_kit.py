import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit.game import (  # noqa: E402
    BYTE_MESSAGE,
    GUESS_MESSAGE,
    LENGTH_MESSAGE,
    LIMIT_MESSAGE,
    TYPE_MESSAGE,
    AesEcbGame,
    GameError,
    aes_ecb_encrypt,
)
from oracle import fixture_output  # noqa: E402


def scheduled(bit, key=bytes(range(16)), replies=()):
    """A game whose hidden bit, key and random-world replies are fixed by the test."""
    draws = iter([bytes([bit]), key, *replies])
    return AesEcbGame(lambda size: next(draws, None) or bytes(size))


def solution(oracle):
    ciphertext = oracle.encrypt(bytes(32))
    return 1 if ciphertext[:16] == ciphertext[16:] else 0


def control(oracle):
    # The solution without its idea: two different blocks, so real ECB never repeats.
    ciphertext = oracle.encrypt(bytes(range(32)))
    return 1 if ciphertext[:16] == ciphertext[16:] else 0


class KitTests(unittest.TestCase):
    def test_fixtures(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        for case in cases:
            self.assertEqual(fixture_output(case).hex(), case["ciphertext"], case["name"])

    def test_known_attack_and_inverted_control(self):
        real_entropy = iter([bytes([1]), bytes(range(16)), bytes(32)])
        real = AesEcbGame(lambda size: next(real_entropy))
        ciphertext = real.encrypt(bytes(32))
        self.assertTrue(real.finish(1 if ciphertext[:16] == ciphertext[16:] else 0))

        random_entropy = iter([bytes([0]), bytes(range(16)), bytes(range(32))])
        random_game = AesEcbGame(lambda size: next(random_entropy))
        ciphertext = random_game.encrypt(bytes(32))
        guess = 1 if ciphertext[:16] == ciphertext[16:] else 0
        self.assertTrue(random_game.finish(guess))

    def test_wrong_type_and_query_limit_fail_closed(self):
        game = AesEcbGame()
        for _ in range(8):
            self.assertEqual(len(game.encrypt(bytes(16))), 16)
        with self.assertRaisesRegex(GameError, "at most 8"):
            game.encrypt(bytes(16))
        with self.assertRaisesRegex(GameError, "at most 8"):
            game.finish(0)

    def test_win_rule_is_guess_equals_hidden_bit(self):
        for bit in (0, 1):
            for guess in (0, 1):
                self.assertEqual(scheduled(bit).finish(guess), guess == bit)

    def test_finish_scores_only_0_or_1_and_only_once(self):
        for guess in (2, -1, True, 1.0, "1", None):
            game = scheduled(1)
            with self.assertRaises(GameError, msg=repr(guess)) as caught:
                game.finish(guess)
            self.assertEqual(str(caught.exception), GUESS_MESSAGE, repr(guess))
            with self.assertRaises(GameError, msg=f"{guess!r}: the refusal is sticky"):
                game.finish(1)
        game = scheduled(0)
        self.assertTrue(game.finish(0))
        with self.assertRaisesRegex(GameError, "already ended"):
            game.finish(0)
        with self.assertRaisesRegex(GameError, "already ended"):
            game.encrypt(bytes(16))

    def test_real_world_is_aes_ecb_and_random_world_is_fresh(self):
        key = bytes(range(16))
        real = scheduled(1, key)
        message = bytes(range(64))
        self.assertEqual(real.encrypt(message), aes_ecb_encrypt(key, message))
        self.assertEqual(real.encrypt(message), aes_ecb_encrypt(key, message))
        random_game = scheduled(0, key, [b"\x07" * 32, b"\x09" * 32])
        self.assertEqual(random_game.encrypt(bytes(32)), b"\x07" * 32)
        self.assertEqual(random_game.encrypt(bytes(32)), b"\x09" * 32)

    def test_fresh_bit_and_key_in_every_game(self):
        bits = {AesEcbGame()._bit for _ in range(64)}
        keys = {AesEcbGame()._key for _ in range(64)}
        self.assertEqual(bits, {0, 1})
        self.assertEqual(len(keys), 64)

    def test_solution_wins_and_control_wins_only_random_world_games(self):
        for bit in (0, 1):
            won, _, _ = run_game.play(solution, scheduled(bit, replies=[bytes(range(32))]))
            self.assertTrue(won)
            won, _, guess = run_game.play(control, scheduled(bit, replies=[bytes(range(32))]))
            self.assertEqual(guess, 0)
            self.assertEqual(won, bit == 0)

    def test_messages_are_parsed_as_on_the_page(self):
        accepted = [bytes(16), bytearray(32), memoryview(bytes(48)), [0] * 16, (255,) * 128, [1.0] * 16]
        for message in accepted:
            self.assertEqual(len(scheduled(1).encrypt(message)), len(message), repr(message)[:30])
        refused = [
            ("text", "0" * 16, TYPE_MESSAGE), ("none", None, TYPE_MESSAGE), ("dict", {}, TYPE_MESSAGE), ("int", 16, TYPE_MESSAGE),
            ("empty", b"", LENGTH_MESSAGE), ("15 bytes", bytes(15), LENGTH_MESSAGE), ("17 bytes", bytes(17), LENGTH_MESSAGE),
            ("129 bytes", bytes(129), LENGTH_MESSAGE), ("144 bytes", bytes(144), LENGTH_MESSAGE), ("short list", [0], LENGTH_MESSAGE),
            ("256", [256] * 16, BYTE_MESSAGE), ("-1", [-1] * 16, BYTE_MESSAGE), ("0.5", [0.5] * 16, BYTE_MESSAGE),
            ("bool", [True] * 16, BYTE_MESSAGE), ("text item", ["0"] * 16, BYTE_MESSAGE), ("nested", [[0]] * 16, BYTE_MESSAGE),
        ]
        for label, message, text in refused:
            game = scheduled(1)
            with self.assertRaises(GameError, msg=label) as caught:
                game.encrypt(message)
            self.assertEqual(str(caught.exception), text, label)
            with self.assertRaises(GameError, msg=f"{label}: the refusal is sticky"):
                game.encrypt(bytes(16))

    def test_oracle_offers_encrypt_and_nothing_else(self):
        game = scheduled(1)
        oracle, _, _ = run_game.open_oracle(game)
        self.assertEqual(dir(oracle), ["encrypt"])
        for name in ("_bit", "_key", "finish", "_random_bytes", "_queries", "game"):
            with self.assertRaises(AttributeError, msg=name):
                getattr(oracle, name)
        with self.assertRaisesRegex(AttributeError, "read-only"):
            oracle.finish = lambda guess: True
        self.assertFalse(hasattr(oracle, "__dict__"))

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        programs = [
            lambda oracle: oracle._bit,
            lambda oracle: setattr(oracle, "finish", lambda guess: True) or 0,
            lambda oracle: setattr(oracle, "_queries", 0) or 0,
        ]
        for program in programs:
            with self.assertRaises(AttributeError):
                run_game.play(program, scheduled(1))

    def test_caught_misuse_still_ends_the_game(self):
        def short(oracle):
            try:
                oracle.encrypt(b"x")
            except GameError:
                pass
            return 1

        def ninth(oracle):
            try:
                for _ in range(9):
                    oracle.encrypt(bytes(16))
            except GameError:
                pass
            return 1

        def no_argument(oracle):
            try:
                oracle.encrypt()
            except GameError:
                pass
            return 1

        def two_arguments(oracle):
            try:
                oracle.encrypt(bytes(16), bytes(16))
            except GameError:
                pass
            return 1

        def too_large(oracle):
            try:
                oracle.encrypt([2**60] * 16)
            except GameError:
                pass
            return 1

        cases = [(short, LENGTH_MESSAGE), (ninth, LIMIT_MESSAGE), (no_argument, LENGTH_MESSAGE),
                 (two_arguments, LENGTH_MESSAGE), (too_large, "too large to send")]
        for program, text in cases:
            with self.assertRaises(GameError, msg=program.__name__) as caught:
                run_game.play(program, scheduled(1))
            self.assertIn(text, str(caught.exception), program.__name__)

    def test_a_bytes_subclass_is_sent_as_the_page_sends_it(self):
        class Shown(bytes):
            def __bytes__(self):
                return bytes(32)

        sent = []

        class Recorder(AesEcbGame):
            def encrypt(self, value):
                sent.append(value)
                return super().encrypt(value)

        def program(oracle):
            ciphertext = oracle.encrypt(Shown(bytes(range(32))))
            return 1 if ciphertext[:16] == ciphertext[16:] else 0

        draws = iter([bytes([1]), bytes(range(16))])
        game = Recorder(lambda size: next(draws, None) or bytes(size))
        self.assertEqual(run_game.play(program, game), (True, 1, 1))
        self.assertEqual(sent, [bytes(32)])
        self.assertIs(type(sent[0]), bytes)

    def test_answers_are_converted_as_on_the_page(self):
        self.assertEqual(run_game.play(lambda oracle: True, scheduled(1)), (True, 1, 1))
        self.assertEqual(run_game.play(lambda oracle: False, scheduled(0)), (True, 0, 0))
        for answer in (None, 1.0, "1", 2, -1, b"\x01", [1]):
            with self.assertRaises(GameError, msg=repr(answer)) as caught:
                run_game.play(lambda oracle, answer=answer: answer, scheduled(1))
            self.assertTrue(str(caught.exception) == GUESS_MESSAGE or "without returning" in str(caught.exception), repr(answer))

    def test_exit_is_an_error(self):
        def leave(oracle):
            raise SystemExit

        with self.assertRaisesRegex(GameError, "exit"):
            run_game.play(leave, scheduled(1))

    def test_async_programs_must_await(self):
        async def good(oracle):
            ciphertext = await oracle.encrypt(bytes(32))
            return 1 if ciphertext[:16] == ciphertext[16:] else 0

        async def forgets(oracle):
            oracle.encrypt(bytes(32))
            return 1

        self.assertTrue(run_game.play(good, scheduled(1))[0])
        with self.assertRaisesRegex(GameError, "Await every oracle.encrypt call"):
            run_game.play(forgets, scheduled(1))

    def test_run_game_command(self):
        def run(path, trials):
            return subprocess.run([sys.executable, "run_game.py", str(path), "--trials", str(trials)],
                                  cwd=ROOT, capture_output=True, text=True, timeout=60)

        good = run("solutions/repeated_blocks.py", 30)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn("30/30 wins", good.stdout)
        starter = run("starters/adversary.py", 10)
        self.assertEqual(starter.returncode, 0, starter.stderr)
        self.assertIn("game 10:", starter.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def adversary(oracle) -> int:\n    return oracle._bit\n", encoding="utf-8")
            refused = run(cheat, 10)
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method '_bit'", refused.stdout)
        self.assertIn("no success rate", refused.stdout)


if __name__ == "__main__":
    unittest.main()
