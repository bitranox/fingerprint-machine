"""The public key of the TPM's endorsement key (EK), as a hash both operating systems agree on.

The EK is the TPM's identity: a move to another TPM (a new host, a vTPM recreated without its
state) gives a new one, and everything sealed to the old TPM stops opening. The reading records
the SHA-256 of the key's PKCS#1 ``RSAPublicKey`` encoding, upper case. That is the hash Windows
reports as ``PublicKeyHash`` (``Get-TpmEndorsementKeyInfo -HashAlgorithm Sha256``; measured equal
on a Windows 11 test VM), so a Windows and a Linux reading of one TPM show the same value.

Windows keeps the key in the registry as a ``BCRYPT_RSAPUBLIC_BLOB``: a 24-byte header (magic
``RSA1``, bit length, then the byte counts of the exponent, modulus and the two primes, all u32
little-endian), followed by the exponent and the modulus, big-endian. Linux has no such copy, so
the key is taken from the RSA EK certificate the manufacturer stored in the TPM.

Contents:
    * :class:`EkPublicKey` - the key's algorithm, size and hash.
    * :func:`ek_public_key_from_bcrypt_blob` - from the Windows registry blob.
    * :func:`ek_public_key_from_certificate` - from a DER EK certificate.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

if TYPE_CHECKING:
    from .json_types import JsonObject

_RSA_PUBLIC_MAGIC: Final = b"RSA1"
_BLOB_HEADER: Final = struct.Struct("<4sIIIII")


@dataclass(frozen=True, slots=True)
class EkPublicKey:
    """An endorsement key's public half, reduced to what a reading records."""

    algorithm: str
    bits: int
    sha256: str

    def as_json(self) -> JsonObject:
        """Return the key as a reading's row fields."""
        return {"algorithm": self.algorithm, "bits": self.bits, "sha256": self.sha256}


def _from_numbers(numbers: rsa.RSAPublicNumbers) -> EkPublicKey:
    key = numbers.public_key()
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
    return EkPublicKey(algorithm="rsa", bits=key.key_size, sha256=hashlib.sha256(der).hexdigest().upper())


def ek_public_key_from_bcrypt_blob(blob: bytes) -> EkPublicKey:
    """Return the key held in a Windows ``BCRYPT_RSAPUBLIC_BLOB``.

    Raises:
        ValueError: the blob is not an RSA public key blob, or shorter than its header says.

    Examples:
        >>> ek_public_key_from_bcrypt_blob(b"XXXX" + bytes(20))
        Traceback (most recent call last):
        ...
        ValueError: not a BCRYPT_RSAPUBLIC_BLOB (magic b'XXXX')
    """
    if len(blob) < _BLOB_HEADER.size:
        raise ValueError(f"BCRYPT_RSAPUBLIC_BLOB of {len(blob)} bytes is shorter than its header")
    magic, _bits, exponent_len, modulus_len, _p1, _p2 = _BLOB_HEADER.unpack_from(blob)
    if magic != _RSA_PUBLIC_MAGIC:
        raise ValueError(f"not a BCRYPT_RSAPUBLIC_BLOB (magic {magic!r})")
    end = _BLOB_HEADER.size + exponent_len + modulus_len
    if len(blob) < end:
        raise ValueError(f"BCRYPT_RSAPUBLIC_BLOB of {len(blob)} bytes, its header names {end}")
    exponent = int.from_bytes(blob[_BLOB_HEADER.size : _BLOB_HEADER.size + exponent_len], "big")
    modulus = int.from_bytes(blob[_BLOB_HEADER.size + exponent_len : end], "big")
    return _from_numbers(rsa.RSAPublicNumbers(exponent, modulus))


def ek_public_key_from_certificate(der: bytes) -> EkPublicKey:
    """Return the RSA key a DER EK certificate certifies.

    Raises:
        ValueError: the certificate does not parse, or certifies a key that is not RSA or that the
            cryptography library does not know (the TCG lets an EK certificate name RSAES-OAEP).
    """
    certificate = x509.load_der_x509_certificate(der)
    try:
        key = certificate.public_key()
    except UnsupportedAlgorithm as exc:
        # Not a ValueError: past this module it would end the whole reading instead of one answer.
        raise ValueError(f"EK certificate key cannot be read: {exc}") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError(f"EK certificate key is {type(key).__name__}, not RSA")
    return _from_numbers(key.public_numbers())


__all__ = ["EkPublicKey", "ek_public_key_from_bcrypt_blob", "ek_public_key_from_certificate"]
