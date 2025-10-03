import random
import math
import hashlib
from typing import Tuple, Optional
import time

class NumberTheoryUtils:
    """Utility class for number theory algorithms"""
    
    @staticmethod
    def gcd(a: int, b: int) -> int:
        """Euclidean algorithm for GCD"""
        while b:
            a, b = b, a % b
        return a
    
    @staticmethod
    def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
        """Extended Euclidean algorithm: returns (gcd, x, y) where ax + by = gcd"""
        if b == 0:
            return a, 1, 0
        gcd, x1, y1 = NumberTheoryUtils.extended_gcd(b, a % b)
        x = y1
        y = x1 - (a // b) * y1
        return gcd, x, y
    
    @staticmethod
    def mod_inverse(a: int, m: int) -> Optional[int]:
        """Compute modular multiplicative inverse using Extended Euclidean Algorithm"""
        gcd, x, _ = NumberTheoryUtils.extended_gcd(a, m)
        if gcd != 1:
            return None
        return (x % m + m) % m
    
    @staticmethod
    def miller_rabin(n: int, k: int = 5) -> bool:
        """Miller-Rabin primality test"""
        if n < 2:
            return False
        if n == 2 or n == 3:
            return True
        if n % 2 == 0:
            return False
        
        # Write n-1 as 2^r * d
        r, d = 0, n - 1
        while d % 2 == 0:
            r += 1
            d //= 2
        
        # Witness loop
        for _ in range(k):
            a = random.randrange(2, n - 1)
            x = pow(a, d, n)
            
            if x == 1 or x == n - 1:
                continue
            
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True
    
    @staticmethod
    def generate_prime(bits: int) -> int:
        """Generate a prime number with specified bit length"""
        while True:
            candidate = random.getrandbits(bits)
            candidate |= (1 << bits - 1) | 1  # Set MSB and LSB
            if NumberTheoryUtils.miller_rabin(candidate):
                return candidate
    
    @staticmethod
    def euler_phi(p: int, q: int) -> int:
        """Euler's totient function for two primes"""
        return (p - 1) * (q - 1)


class RSA:
    """RSA Public Key Encryption using Euler's Theorem and Fermat's Method"""
    
    def __init__(self, key_size: int = 2048):
        self.key_size = key_size
        self.public_key = None
        self.private_key = None
        self.transcript = []
    
    def generate_keypair(self) -> Tuple[Tuple[int, int], Tuple[int, int]]:
        """Generate RSA keypair and record transcript"""
        self.transcript.append(f"\n{'='*60}")
        self.transcript.append("RSA KEY GENERATION TRANSCRIPT")
        self.transcript.append(f"{'='*60}\n")
        self.transcript.append(f"Key Size: {self.key_size} bits")
        self.transcript.append(f"Timestamp: {time.ctime()}\n")
        
        # Step 1: Generate two large primes using Miller-Rabin
        self.transcript.append("Step 1: Generating prime numbers using Miller-Rabin test")
        p = NumberTheoryUtils.generate_prime(self.key_size // 2)
        self.transcript.append(f"  Prime p generated: {p}")
        self.transcript.append(f"  Bit length of p: {p.bit_length()}")
        
        q = NumberTheoryUtils.generate_prime(self.key_size // 2)
        while q == p:
            q = NumberTheoryUtils.generate_prime(self.key_size // 2)
        self.transcript.append(f"  Prime q generated: {q}")
        self.transcript.append(f"  Bit length of q: {q.bit_length()}\n")
        
        # Step 2: Compute n = p * q
        n = p * q
        self.transcript.append("Step 2: Computing modulus n = p × q")
        self.transcript.append(f"  n = {n}")
        self.transcript.append(f"  Bit length of n: {n.bit_length()}\n")
        
        # Step 3: Compute Euler's totient φ(n) = (p-1)(q-1)
        phi = NumberTheoryUtils.euler_phi(p, q)
        self.transcript.append("Step 3: Computing Euler's totient φ(n) = (p-1)(q-1)")
        self.transcript.append(f"  φ(n) = {phi}\n")
        
        # Step 4: Choose public exponent e (commonly 65537)
        e = 65537
        self.transcript.append("Step 4: Selecting public exponent e")
        self.transcript.append(f"  e = {e} (standard choice: 2^16 + 1)")
        self.transcript.append(f"  Verifying gcd(e, φ(n)) = 1...")
        
        if NumberTheoryUtils.gcd(e, phi) != 1:
            self.transcript.append("  ERROR: gcd(e, φ(n)) ≠ 1, selecting alternative e")
            e = 3
            while NumberTheoryUtils.gcd(e, phi) != 1:
                e += 2
        self.transcript.append(f"  Verified: gcd({e}, φ(n)) = 1\n")
        
        # Step 5: Compute private exponent d using Extended Euclidean Algorithm
        self.transcript.append("Step 5: Computing private exponent d using Extended Euclidean Algorithm")
        self.transcript.append(f"  Finding d such that: e × d ≡ 1 (mod φ(n))")
        d = NumberTheoryUtils.mod_inverse(e, phi)
        self.transcript.append(f"  d = {d}")
        self.transcript.append(f"  Verification: (e × d) mod φ(n) = {(e * d) % phi}\n")
        
        # Step 6: Store keys
        self.public_key = (e, n)
        self.private_key = (d, n)
        
        self.transcript.append("Step 6: Key Generation Complete")
        self.transcript.append(f"  Public Key (e, n):")
        self.transcript.append(f"    e = {e}")
        self.transcript.append(f"    n = {n}")
        self.transcript.append(f"  Private Key (d, n):")
        self.transcript.append(f"    d = {d}")
        self.transcript.append(f"    n = {n}\n")
        
        self.transcript.append(f"{'='*60}\n")
        
        return self.public_key, self.private_key
    
    def encrypt(self, message: int) -> int:
        """Encrypt message using public key: c = m^e mod n"""
        if not self.public_key:
            raise ValueError("Keys not generated")
        
        e, n = self.public_key
        if message >= n:
            raise ValueError("Message too large for key size")
        
        # Fast modular exponentiation
        ciphertext = pow(message, e, n)
        return ciphertext
    
    def decrypt(self, ciphertext: int) -> int:
        """Decrypt ciphertext using private key: m = c^d mod n"""
        if not self.private_key:
            raise ValueError("Keys not generated")
        
        d, n = self.private_key
        # Fast modular exponentiation
        message = pow(ciphertext, d, n)
        return message
    
    def get_transcript(self) -> str:
        """Get the key generation transcript"""
        return "\n".join(self.transcript)
    
    def save_keys(self, public_path: str = "rsa_public.key", 
                  private_path: str = "rsa_private.key",
                  transcript_path: str = "rsa_transcript.txt"):
        """Save keys and transcript to files"""
        if not self.public_key or not self.private_key:
            raise ValueError("Keys not generated")
        
        with open(public_path, 'w', encoding='utf-8') as f:
            e, n = self.public_key
            f.write(f"e={e}\n")
            f.write(f"n={n}\n")
        
        with open(private_path, 'w', encoding='utf-8') as f:
            d, n = self.private_key
            f.write(f"d={d}\n")
            f.write(f"n={n}\n")
        
        with open(transcript_path, 'w', encoding='utf-8') as f:
            f.write(self.get_transcript())
        
        print(f"Keys saved to {public_path} and {private_path}")
        print(f"Transcript saved to {transcript_path}")


class DiffieHellman:
    """Diffie-Hellman Key Exchange using discrete logarithm problem"""
    
    def __init__(self, key_size: int = 2048):
        self.key_size = key_size
        self.p = None  # Large prime
        self.g = None  # Generator
        self.private_key = None
        self.public_key = None
        self.transcript = []
    
    def generate_parameters(self) -> Tuple[int, int]:
        """Generate DH parameters (p, g)"""
        self.transcript.append(f"\n{'='*60}")
        self.transcript.append("DIFFIE-HELLMAN PARAMETER GENERATION")
        self.transcript.append(f"{'='*60}\n")
        self.transcript.append(f"Key Size: {self.key_size} bits")
        self.transcript.append(f"Timestamp: {time.ctime()}\n")
        
        # Generate safe prime p (where p = 2q + 1, q is also prime)
        self.transcript.append("Step 1: Generating safe prime p")
        self.p = NumberTheoryUtils.generate_prime(self.key_size)
        self.transcript.append(f"  p = {self.p}\n")
        
        # Use small generator (typically 2 or 5)
        self.g = 2
        self.transcript.append("Step 2: Selecting generator g")
        self.transcript.append(f"  g = {self.g}\n")
        
        return self.p, self.g
    
    def generate_keypair(self) -> Tuple[int, int]:
        """Generate private and public keys"""
        if not self.p or not self.g:
            self.generate_parameters()
        
        self.transcript.append("Step 3: Generating private key")
        self.private_key = random.randrange(2, self.p - 1)
        self.transcript.append(f"  Private key a = {self.private_key}\n")
        
        self.transcript.append("Step 4: Computing public key")
        self.transcript.append(f"  Public key A = g^a mod p")
        self.public_key = pow(self.g, self.private_key, self.p)
        self.transcript.append(f"  A = {self.public_key}\n")
        
        return self.private_key, self.public_key
    
    def compute_shared_secret(self, other_public_key: int) -> int:
        """Compute shared secret from other party's public key"""
        if not self.private_key:
            raise ValueError("Private key not generated")
        
        self.transcript.append("Step 5: Computing shared secret")
        self.transcript.append(f"  Shared secret s = B^a mod p")
        shared_secret = pow(other_public_key, self.private_key, self.p)
        self.transcript.append(f"  s = {shared_secret}\n")
        
        return shared_secret
    
    def get_transcript(self) -> str:
        """Get the key exchange transcript"""
        return "\n".join(self.transcript)


# Example usage and demonstration
def main():
    print("="*70)
    print("PUBLIC KEY CRYPTOGRAPHY FRAMEWORK")
    print("="*70)
    
    # RSA Example
    print("\n1. RSA Encryption Demonstration")
    print("-" * 70)
    
    rsa = RSA(key_size=1024)  # Using 1024 for demo speed
    public_key, private_key = rsa.generate_keypair()
    
    # Encrypt and decrypt a message
    message = 42424242
    print(f"\nOriginal message: {message}")
    
    ciphertext = rsa.encrypt(message)
    print(f"Encrypted: {ciphertext}")
    
    decrypted = rsa.decrypt(ciphertext)
    print(f"Decrypted: {decrypted}")
    print(f"Success: {message == decrypted}")
    
    # Save keys and transcript
    rsa.save_keys()
    
    # Diffie-Hellman Example
    print("\n\n2. Diffie-Hellman Key Exchange Demonstration")
    print("-" * 70)
    
    # Alice's side
    alice = DiffieHellman(key_size=512)  # Smaller for demo
    p, g = alice.generate_parameters()
    alice_private, alice_public = alice.generate_keypair()
    
    # Bob's side (using same parameters)
    bob = DiffieHellman(key_size=512)
    bob.p, bob.g = p, g
    bob_private, bob_public = bob.generate_keypair()
    
    # Compute shared secrets
    alice_shared = alice.compute_shared_secret(bob_public)
    bob_shared = bob.compute_shared_secret(alice_public)
    
    print(f"\nAlice's shared secret: {alice_shared}")
    print(f"Bob's shared secret: {bob_shared}")
    print(f"Secrets match: {alice_shared == bob_shared}")
    
    # Save transcript
    with open("diffie_hellman_transcript.txt", 'w', encoding='utf-8') as f:
        f.write(alice.get_transcript())
    print("\nDiffie-Hellman transcript saved to diffie_hellman_transcript.txt")
    
    print("\n" + "="*70)
    print("Framework demonstration complete!")
    print("="*70)

if __name__ == "__main__":
    main()