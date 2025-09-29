import hmac
from utils import strxor


class SimpleMAC:
    def __init__(self, key: bytes):
        self.key = key
    def gen(self):
        return self.key
    def tag(self, message: bytes, tag_len: int = None) -> bytes:
        # Repeat or hash key if message is longer than key
        from hashlib import sha256
        if len(self.key) < len(message):
            # Expand key by hashing
            expanded = b''
            ctr = 0
            while len(expanded) < len(message):
                expanded += sha256(self.key + ctr.to_bytes(4, 'big')).digest()
                ctr += 1
            key_bytes = expanded[:len(message)]
        else:
            key_bytes = self.key[:len(message)]
        mac = strxor(message, key_bytes)
        if tag_len is not None:
            return mac[:tag_len]
        return mac
    def ver(self, message: bytes, tag: bytes) -> bool:
        return self.tag(message, len(tag)) == tag


class HMACDemo:
    def __init__(self, key: bytes):
        self.key = key
    def gen(self):
        return self.key
    def tag(self, message: bytes, tag_len: int = None) -> bytes:
        full_tag = hmac.new(self.key, message, 'sha256').digest()
        if tag_len is not None:
            return full_tag[:tag_len]
        return full_tag
    def ver(self, message: bytes, tag: bytes) -> bool:
        return self.tag(message, len(tag)) == tag
