def adversary(oracle) -> int:
    # Send one message made of two equal 16-byte blocks (32 zero bytes).
    ciphertext = oracle.encrypt(bytes(32))
    # ECB encrypts each block on its own with the same key, so equal plaintext
    # blocks always give equal ciphertext blocks. Two random 16-byte blocks are
    # equal only with probability 2^-128.
    return 1 if ciphertext[:16] == ciphertext[16:] else 0
