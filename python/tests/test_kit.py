import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from labkit.game import AesEcbGame, GameError  # noqa: E402
from oracle import fixture_output  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
