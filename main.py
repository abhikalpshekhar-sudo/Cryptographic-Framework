
import os
import time
from prg import SimplePRG, XorShiftPRG, BlumBlumShubPRG
from utils import strxor, shift_cipher_enc, shift_cipher_dec, vigenere_enc, vigenere_dec

otp_key = os.urandom(len(msg))
msg = input("Enter your message: ")

key_int = int(time.time()) & 0xFFFFFFFF
iv = os.urandom(8)
nonce = int.from_bytes(os.urandom(4), 'big')
vig_key = os.urandom(8).decode('latin1')
otp_key = os.urandom(len(msg))
mac_key = os.urandom(16)

print(f"\n[KEYS]")
print(f"Integer key: {key_int}")
print(f"IV: {iv.hex()}")
print(f"Nonce: {nonce}")
print(f"Vigenere key: {vig_key.encode('latin1').hex()}")
print(f"OTP key: {otp_key.hex()}")
print(f"MAC key: {mac_key.hex()}")

def mt_get_prg(self):
    if self.prg_type == 'simple':
        return SimplePRG(self.key)
    elif self.prg_type == 'xorshift':
        return XorShiftPRG(self.key)
    elif self.prg_type == 'bbs':
        return BlumBlumShubPRG(self.key)
    elif self.prg_type == 'mt':
        return MersenneTwisterPRG(self.key)
    else:
        raise ValueError('Unknown PRG type')
ECB._get_prg = mt_get_prg

mt_ecb_ct = mt_ecb.enc(msg)
mt_ecb_pt = mt_ecb.dec(mt_ecb_ct)
print(f"MersenneTwister ECB: {mt_ecb_ct.hex()}")
print(f"MersenneTwister ECB Decrypt: {mt_ecb_pt}")

print("\n[CIPHERTEXTS]")
print(f"ECB: {ecb_ct.hex()}")
print(f"CBC: {cbc_ct.hex()}")
print(f"CTR: {ctr_ct.hex()}")
print(f"OFB: {ofb_ct.hex()}")
print(f"OTP: {otp_ct.hex()}")
print(f"Shift: {shift_ct.encode('latin1').hex()}")
print(f"Vigenere: {vig_ct.encode('latin1').hex()}")

print("\n[DECRYPTIONS]")
print(f"ECB: {ecb_pt}")
print(f"CBC: {cbc_pt}")
print(f"CTR: {ctr_pt}")
print(f"OFB: {ofb_pt}")
print(f"OTP: {otp_pt}")
print(f"Shift: {shift_pt}")
print(f"Vigenere: {vig_pt}")

print("\n[MACS]")
print(f"SimpleMAC tag: {simple_tag.hex()} Verified: {simple_ver}")
print(f"HMACDemo tag: {hmac_tag.hex()} Verified: {hmac_ver}")

# ECB
ecb = ECB(key_int, prg_type='simple')
ecb_ct = ecb.enc(msg)
ecb_pt = ecb.dec(ecb_ct)

# CBC
cbc = CBC(key_int, iv, prg_type='xorshift')
cbc_ct = cbc.enc(msg)
cbc_pt = cbc.dec(cbc_ct)

# CTR
ctr = CTR(key_int, nonce, prg_type='bbs')
ctr_ct = ctr.enc(msg)
ctr_pt = ctr.dec(ctr_ct)

# OFB
ofb = OFB(key_int, iv, prg_type='simple')
ofb_ct = ofb.enc(msg)
ofb_pt = ofb.dec(ofb_ct)

# OTP
otp = OTP(otp_key)
otp_ct = otp.enc(msg)
otp_pt = otp.dec(otp_ct)

# Shift Cipher
shift_key = 7
shift_ct = shift_cipher_enc(msg, shift_key)
shift_pt = shift_cipher_dec(shift_ct, shift_key)

# Vigenere Cipher
vig_ct = vigenere_enc(msg, vig_key)
vig_pt = vigenere_dec(vig_ct, vig_key)

# MACs
simple_mac = SimpleMAC(mac_key)
simple_tag = simple_mac.tag(msg.encode())
simple_ver = simple_mac.ver(msg.encode(), simple_tag)

hmac_demo = HMACDemo(mac_key)
hmac_tag = hmac_demo.tag(msg.encode())
hmac_ver = hmac_demo.ver(msg.encode(), hmac_tag)

print("\n[CIPHERTEXTS]")
print(f"ECB: {ecb_ct.hex()}")
print(f"CBC: {cbc_ct.hex()}")
print(f"CTR: {ctr_ct.hex()}")
print(f"OFB: {ofb_ct.hex()}")
print(f"OTP: {otp_ct.hex()}")
print(f"Shift: {shift_ct.encode('latin1').hex()}")
print(f"Vigenere: {vig_ct.encode('latin1').hex()}")

print("\n[DECRYPTIONS]")
print(f"ECB: {ecb_pt}")
print(f"CBC: {cbc_pt}")
print(f"CTR: {ctr_pt}")
print(f"OFB: {ofb_pt}")
print(f"OTP: {otp_pt}")
print(f"Shift: {shift_pt}")
print(f"Vigenere: {vig_pt}")

print("\n[MACS]")
print(f"SimpleMAC tag: {simple_tag.hex()} Verified: {simple_ver}")
print(f"HMACDemo tag: {hmac_tag.hex()} Verified: {hmac_ver}")
