def adversary(oracle) -> int:
    ciphertext = oracle.encrypt(bytes(32))
    return 1 if ciphertext[:16] == ciphertext[16:] else 0
