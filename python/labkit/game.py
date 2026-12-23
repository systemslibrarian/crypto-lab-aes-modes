"""Native AES-ECB challenger matching the browser experiment semantics.

For this classroom game only. AES comes from the maintained `cryptography`
package; it is not reimplemented here.
"""

import math
import secrets

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


QUERY_LIMIT = 8

# The same refusal texts as the page (src/attack-challenge/game.ts).
TYPE_MESSAGE = "oracle.encrypt expects bytes (in JavaScript: an array or Uint8Array)."
LENGTH_MESSAGE = "Send 16–128 bytes, in multiples of 16. This game does not add padding."
BYTE_MESSAGE = "Every message byte must be an integer from 0 through 255."
LIMIT_MESSAGE = "This game permits at most 8 oracle queries."
GUESS_MESSAGE = "adversary(oracle) must return the number 0 or 1."


class GameError(Exception):
    """Fail-closed game or student-program error."""


def aes_ecb_encrypt(key, message):
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(message) + encryptor.finalize()


def _byte(value):
    """One list item, decided as the page decides it: a whole number from 0 to 255."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GameError(BYTE_MESSAGE)
    if isinstance(value, float) and not (math.isfinite(value) and value.is_integer()):
        raise GameError(BYTE_MESSAGE)
    if not 0 <= value <= 255:
        raise GameError(BYTE_MESSAGE)
    return int(value)


def _message_bytes(value):
    """Accept what the page accepts from Python: bytes, or a list or tuple of byte values."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        message = bytes(value)
    elif isinstance(value, (list, tuple)):
        message = value
    else:
        raise GameError(TYPE_MESSAGE)
    if len(message) < 16 or len(message) > 128 or len(message) % 16:
        raise GameError(LENGTH_MESSAGE)
    if isinstance(message, bytes):
        return message
    return bytes(_byte(item) for item in message)


class AesEcbGame:
    """One fresh fair-bit game. Both candidate responses are always computed."""

    def __init__(self, random_bytes=secrets.token_bytes):
        self._random_bytes = random_bytes
        self._bit = random_bytes(1)[0] & 1
        self._key = random_bytes(16)
        self._queries = 0
        self._closed = False
        self._failure = None

    def _available(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("This game has already ended.")

    def encrypt(self, value):
        try:
            self._available()
            message = _message_bytes(value)
            if self._queries >= QUERY_LIMIT:
                raise GameError(LIMIT_MESSAGE)
            self._queries += 1
            real = aes_ecb_encrypt(self._key, message)
            random_reply = self._random_bytes(len(message))
            if len(random_reply) != len(message):
                raise GameError("The entropy source returned the wrong number of bytes.")
            return real if self._bit == 1 else random_reply
        except Exception as cause:
            self._failure = cause if isinstance(cause, GameError) else GameError(str(cause))
            raise self._failure

    def finish(self, guess):
        self._available()
        if type(guess) is not int or guess not in (0, 1):
            self._failure = GameError(GUESS_MESSAGE)
            raise self._failure
        self._closed = True
        return guess == self._bit
