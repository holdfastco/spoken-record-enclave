"""X-Wing keys, the hybrid of ML-KEM-768 and X25519, as the job and the Mac hold them.

An X-Wing public key travels as 1,216 bytes: the ML-KEM-768 encapsulation key, 1,184 bytes, then the X25519 public
key, 32 bytes, the order CryptoKit's XWingMLKEM768X25519.PublicKey.rawRepresentation gives. The library holds such a
key as its two parts and has no single form of it, so the bytes are split and joined here.
"""

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, MLKEM768X25519PrivateKey, MLKEM768X25519PublicKey, Suite

MLKEM_LENGTH = 1184
LENGTH = MLKEM_LENGTH + 32
# The one suite the request and the reply are sealed with: CryptoKit's HPKE.Ciphersuite
# .XWingMLKEM768X25519_SHA256_AES_GCM_256, base mode, no associated data.
SUITE = Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM)
# A key of this process's own, used for nothing but the check below and never sent.
_PROBE = X25519PrivateKey.generate()


def raw(mlkem_public, x25519_public):
    """The 1,216 bytes of a public key, from its two parts."""
    return mlkem_public.public_bytes_raw() + x25519_public.public_bytes_raw()


def from_parts(mlkem_private, x25519_private):
    """(the private key, its raw public key) from its two parts."""
    return (MLKEM768X25519PrivateKey(mlkem_private, x25519_private),
            raw(mlkem_private.public_key(), x25519_private.public_key()))


def generate():
    """A new pair for one job: (the private key, its raw public key)."""
    return from_parts(MLKEM768PrivateKey.generate(), X25519PrivateKey.generate())


def public_key(data):
    """The public key of 1,216 bytes, or ValueError when it is another length, either part is refused, or its X25519
    half is of low order. A low-order half, 32 zero bytes among them, gives every exchange with it the same all-zero
    secret, so the X25519 half would add nothing to the sealing; the library takes such a half and refuses it only at
    the exchange, which is the reply's sealing, after the part is transcribed. So an exchange is made here, with a key
    of this process's own, and the library's refusal of its all-zero result refuses the key before any audio is read."""
    data = bytes(data)
    if len(data) != LENGTH:
        raise ValueError("not an X-Wing public key's length")
    x25519 = X25519PublicKey.from_public_bytes(data[MLKEM_LENGTH:])
    try:
        _PROBE.exchange(x25519)
    except ValueError:
        raise ValueError("the X25519 half is of low order") from None
    return MLKEM768X25519PublicKey(MLKEM768PublicKey.from_public_bytes(data[:MLKEM_LENGTH]), x25519)
