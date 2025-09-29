def strxor(a: bytes, b: bytes) -> bytes:
    assert len(a) == len(b)
    return bytes([x ^ y for x, y in zip(a, b)])

def shift_cipher_enc(plaintext: str, key: int) -> str:
    return ''.join(chr((ord(c) + key) % 256) for c in plaintext)

def shift_cipher_dec(ciphertext: str, key: int) -> str:
    return ''.join(chr((ord(c) - key) % 256) for c in ciphertext)

def vigenere_enc(plaintext: str, key: str) -> str:
    key_bytes = key.encode()
    pt_bytes = plaintext.encode()
    return ''.join(chr((pt_bytes[i] + key_bytes[i % len(key_bytes)]) % 256) for i in range(len(pt_bytes)))

def vigenere_dec(ciphertext: str, key: str) -> str:
    key_bytes = key.encode()
    ct_bytes = ciphertext.encode()
    return ''.join(chr((ct_bytes[i] - key_bytes[i % len(key_bytes)]) % 256) for i in range(len(ct_bytes)))

def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)

def pkcs7_unpad(data: bytes) -> bytes:
    pad_len = data[-1]
    if pad_len < 1 or pad_len > len(data):
        raise ValueError('Invalid padding')
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError('Invalid padding')
    return data[:-pad_len]
