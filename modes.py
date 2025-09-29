from utils import strxor
from prg import SimplePRG, XorShiftPRG, BlumBlumShubPRG

class ECB:
    def __init__(self, key: int, prg_type='simple'):
        self.key = key
        self.prg_type = prg_type
    def gen(self, length: int) -> bytes:
        prg = self._get_prg()
        return prg.next_bytes(length)
    def enc(self, plaintext: str) -> bytes:
        pt = plaintext.encode()
        keystream = self.gen(len(pt))
        return strxor(pt, keystream)
    def dec(self, ciphertext: bytes) -> str:
        keystream = self.gen(len(ciphertext))
        return strxor(ciphertext, keystream).decode()
    def _get_prg(self):
        if self.prg_type == 'simple':
            return SimplePRG(self.key)
        elif self.prg_type == 'xorshift':
            return XorShiftPRG(self.key)
        elif self.prg_type == 'bbs':
            return BlumBlumShubPRG(self.key)
        else:
            raise ValueError('Unknown PRG type')

class CBC:
    def __init__(self, key: int, iv: bytes, prg_type='simple'):
        self.key = key
        self.iv = iv
        self.prg_type = prg_type
    def gen(self, length: int) -> bytes:
        prg = self._get_prg()
        return prg.next_bytes(length)
    def enc(self, plaintext: str) -> bytes:
        from utils import pkcs7_pad
        pt = plaintext.encode()
        block_size = len(self.iv)
        pt = pkcs7_pad(pt, block_size)
        prg = self._get_prg()
        prev = self.iv
        ct = b''
        for i in range(0, len(pt), block_size):
            block = pt[i:i+block_size]
            xored = strxor(block, prev)
            enc_block = strxor(xored, prg.next_bytes(block_size))
            ct += enc_block
            prev = enc_block
        return ct
    def dec(self, ciphertext: bytes) -> str:
        from utils import pkcs7_unpad
        block_size = len(self.iv)
        prg = self._get_prg()
        prev = self.iv
        pt = b''
        for i in range(0, len(ciphertext), block_size):
            block = ciphertext[i:i+block_size]
            keystream = prg.next_bytes(block_size)
            xored = strxor(block, keystream)
            dec_block = strxor(xored, prev)
            pt += dec_block
            prev = block
        pt = pkcs7_unpad(pt)
        return pt.decode()
    def _get_prg(self):
        if self.prg_type == 'simple':
            return SimplePRG(self.key)
        elif self.prg_type == 'xorshift':
            return XorShiftPRG(self.key)
        elif self.prg_type == 'bbs':
            return BlumBlumShubPRG(self.key)
        else:
            raise ValueError('Unknown PRG type')

class CTR:
    def __init__(self, key: int, nonce: int, prg_type='simple'):
        self.key = key
        self.nonce = nonce
        self.prg_type = prg_type
    def gen(self, length: int) -> bytes:
        prg = self._get_prg()
        return prg.next_bytes(length)
    def enc(self, plaintext: str) -> bytes:
        pt = plaintext.encode()
        prg = self._get_prg()
        keystream = b''
        counter = self.nonce
        for _ in range((len(pt) + 15) // 16):
            prg.state = self.key ^ counter
            keystream += prg.next_bytes(16)
            counter += 1
        return strxor(pt, keystream[:len(pt)])
    def dec(self, ciphertext: bytes) -> str:
        prg = self._get_prg()
        keystream = b''
        counter = self.nonce
        for _ in range((len(ciphertext) + 15) // 16):
            prg.state = self.key ^ counter
            keystream += prg.next_bytes(16)
            counter += 1
        return strxor(ciphertext, keystream[:len(ciphertext)]).decode()
    def _get_prg(self):
        if self.prg_type == 'simple':
            return SimplePRG(self.key)
        elif self.prg_type == 'xorshift':
            return XorShiftPRG(self.key)
        elif self.prg_type == 'bbs':
            return BlumBlumShubPRG(self.key)
        else:
            raise ValueError('Unknown PRG type')

class OFB:
    def __init__(self, key: int, iv: bytes, prg_type='simple'):
        self.key = key
        self.iv = iv
        self.prg_type = prg_type
    def gen(self, length: int) -> bytes:
        prg = self._get_prg()
        return prg.next_bytes(length)
    def enc(self, plaintext: str) -> bytes:
        from utils import pkcs7_pad
        pt = plaintext.encode()
        block_size = len(self.iv)
        pt = pkcs7_pad(pt, block_size)
        prg = self._get_prg()
        output = self.iv
        keystream = b''
        for _ in range((len(pt) + block_size - 1) // block_size):
            output = prg.next_bytes(block_size)
            keystream += output
        return strxor(pt, keystream[:len(pt)])
    def dec(self, ciphertext: bytes) -> str:
        from utils import pkcs7_unpad
        block_size = len(self.iv)
        prg = self._get_prg()
        output = self.iv
        keystream = b''
        for _ in range((len(ciphertext) + block_size - 1) // block_size):
            output = prg.next_bytes(block_size)
            keystream += output
        pt = strxor(ciphertext, keystream[:len(ciphertext)])
        pt = pkcs7_unpad(pt)
        return pt.decode()
    def _get_prg(self):
        if self.prg_type == 'simple':
            return SimplePRG(self.key)
        elif self.prg_type == 'xorshift':
            return XorShiftPRG(self.key)
        elif self.prg_type == 'bbs':
            return BlumBlumShubPRG(self.key)
        else:
            raise ValueError('Unknown PRG type')

class OTP:
    def __init__(self, key: bytes):
        self.key = key
    def gen(self, length: int) -> bytes:
        assert len(self.key) >= length
        return self.key[:length]
    def enc(self, plaintext: str) -> bytes:
        pt = plaintext.encode()
        return strxor(pt, self.key[:len(pt)])
    def dec(self, ciphertext: bytes) -> str:
        return strxor(ciphertext, self.key[:len(ciphertext)]).decode()
