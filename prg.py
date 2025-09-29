import time

class SimplePRG:
    def __init__(self, seed: int):
        self.state = seed & 0xFFFFFFFF
    def next_byte(self) -> int:
        self.state = (1103515245 * self.state + 12345) & 0x7FFFFFFF
        return (self.state >> 16) & 0xFF
    def next_bytes(self, n: int) -> bytes:
        return bytes([self.next_byte() for _ in range(n)])

class XorShiftPRG:
    def __init__(self, seed: int):
        self.state = seed & 0xFFFFFFFF
    def next_byte(self) -> int:
        x = self.state
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= (x >> 17)
        x ^= (x << 5) & 0xFFFFFFFF
        self.state = x & 0xFFFFFFFF
        return (self.state >> 16) & 0xFF
    def next_bytes(self, n: int) -> bytes:
        return bytes([self.next_byte() for _ in range(n)])

class BlumBlumShubPRG:
    def __init__(self, seed: int):
        self.n = 383 * 503 # small primes for demo
        self.state = (seed * seed) % self.n
    def next_byte(self) -> int:
        self.state = pow(self.state, 2, self.n)
        return self.state & 0xFF
    def next_bytes(self, n: int) -> bytes:
        return bytes([self.next_byte() for _ in range(n)])
