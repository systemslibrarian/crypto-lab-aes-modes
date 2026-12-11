"""Native AES-ECB challenger matching the browser experiment semantics."""

import secrets

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


QUERY_LIMIT = 8


class GameError(Exception):
    """Fail-closed game or student-program error."""


def aes_ecb_encrypt(key, message):
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(message) + encryptor.finalize()


def _message_bytes(value):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise GameError("oracle.encrypt expects bytes.")
    message = bytes(value)
    if len(message) < 16 or len(message) > 128 or len(message) % 16:
        raise GameError("Send 16–128 bytes in whole 16-byte blocks.")
    return message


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
                raise GameError("This game permits at most 8 oracle queries.")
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
            self._failure = GameError("adversary(oracle) must return the number 0 or 1.")
            raise self._failure
        self._closed = True
        return guess == self._bit
