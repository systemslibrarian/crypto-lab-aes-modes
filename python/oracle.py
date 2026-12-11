"""Public imports and deterministic fixture adapter for the AES Modes kit."""

from labkit.game import AesEcbGame, aes_ecb_encrypt


def create_game():
    """Create a fresh private real-versus-random AES-ECB game."""
    return AesEcbGame()


def fixture_output(case):
    """Compute a public AES-ECB fixture independently with cryptography."""
    return aes_ecb_encrypt(bytes.fromhex(case["key"]), bytes.fromhex(case["message"]))
