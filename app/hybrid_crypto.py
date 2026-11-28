"""
hybrid_crypto.py
Implementasi Hybrid Cryptography: AES-256-GCM (data) + RSA-OAEP SHA-256 (kunci).

Format kontainer terenkripsi (versi 1, "HCS1"):

    offset  panjang  isi
    0       4        magic  = b"HCS1"
    4       2        L      = panjang wrapped key (uint16, big-endian)
    6       L        wrapped key = RSA-OAEP(SHA-256, MGF1-SHA-256)(kunci AES 32 byte)
    6+L     12       IV/nonce acak (96-bit)
    18+L    n+16     ciphertext || tag GCM (128-bit)

AAD (Additional Authenticated Data) = byte [0 : 6+L], yaitu magic + L + wrapped key.
Dengan AAD ini, perubahan sekecil apa pun pada header ikut terdeteksi saat dekripsi.
Format identik dengan implementasi browser (app/static/hybrid.js) sehingga
file yang dienkripsi di browser dapat didekripsi oleh modul ini, dan sebaliknya.
"""
from __future__ import annotations

import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"HCS1"
AES_KEY_BYTES = 32      # AES-256
IV_BYTES = 12           # 96-bit nonce (rekomendasi NIST SP 800-38D)
TAG_BYTES = 16          # 128-bit authentication tag


class DecryptionError(Exception):
    """Dilempar bila kontainer rusak, dimodifikasi, atau kunci privat salah."""


def _oaep() -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


# ------------------------------------------------------------------ kunci RSA
def generate_rsa_keypair(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def private_key_to_pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def public_key_to_pem(key) -> bytes:
    pub = key.public_key() if hasattr(key, "public_key") else key
    return pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private_key(pem: bytes) -> rsa.RSAPrivateKey:
    return serialization.load_pem_private_key(pem, password=None)


def load_public_key(pem: bytes) -> rsa.RSAPublicKey:
    return serialization.load_pem_public_key(pem)


# ------------------------------------------------------- enkripsi / dekripsi
def encrypt(data: bytes, public_key: rsa.RSAPublicKey) -> bytes:
    """Enkripsi `data`; kunci AES sesi baru dibuat untuk setiap file."""
    aes_key = AESGCM.generate_key(bit_length=256)
    wrapped = public_key.encrypt(aes_key, _oaep())
    header = MAGIC + struct.pack(">H", len(wrapped)) + wrapped
    iv = os.urandom(IV_BYTES)
    ct_and_tag = AESGCM(aes_key).encrypt(iv, data, header)
    return header + iv + ct_and_tag


def parse_container(blob: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Mengembalikan (header, wrapped_key, iv, ct_and_tag)."""
    if len(blob) < 6 or blob[:4] != MAGIC:
        raise DecryptionError("Magic number tidak valid / bukan kontainer HCS1")
    (klen,) = struct.unpack(">H", blob[4:6])
    hdr_end = 6 + klen
    if len(blob) < hdr_end + IV_BYTES + TAG_BYTES:
        raise DecryptionError("Kontainer terpotong")
    header = blob[:hdr_end]
    wrapped = blob[6:hdr_end]
    iv = blob[hdr_end:hdr_end + IV_BYTES]
    ct_and_tag = blob[hdr_end + IV_BYTES:]
    return header, wrapped, iv, ct_and_tag


def decrypt(blob: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    header, wrapped, iv, ct_and_tag = parse_container(blob)
    try:
        aes_key = private_key.decrypt(wrapped, _oaep())
    except ValueError as exc:  # kunci privat salah / wrapped key rusak
        raise DecryptionError("Gagal membuka kunci AES (RSA-OAEP)") from exc
    try:
        return AESGCM(aes_key).decrypt(iv, ct_and_tag, header)
    except InvalidTag as exc:
        raise DecryptionError("Verifikasi tag GCM gagal: data dimodifikasi") from exc


def container_overhead(rsa_bits: int = 2048) -> int:
    """Overhead tetap per file dalam byte."""
    return 4 + 2 + rsa_bits // 8 + IV_BYTES + TAG_BYTES


# ------------------------------------------------------------------ CLI kecil
if __name__ == "__main__":
    import argparse
    import pathlib

    p = argparse.ArgumentParser(description="Hybrid crypto CLI (AES-256-GCM + RSA-OAEP)")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("keygen"); g.add_argument("--bits", type=int, default=2048); g.add_argument("--out", default="user")
    e = sub.add_parser("enc"); e.add_argument("pub"); e.add_argument("infile"); e.add_argument("outfile")
    d = sub.add_parser("dec"); d.add_argument("priv"); d.add_argument("infile"); d.add_argument("outfile")
    a = p.parse_args()
    if a.cmd == "keygen":
        k = generate_rsa_keypair(a.bits)
        pathlib.Path(a.out + "_private.pem").write_bytes(private_key_to_pem(k))
        pathlib.Path(a.out + "_public.pem").write_bytes(public_key_to_pem(k))
        print("Kunci dibuat:", a.out + "_private.pem", a.out + "_public.pem")
    elif a.cmd == "enc":
        pub = load_public_key(pathlib.Path(a.pub).read_bytes())
        pathlib.Path(a.outfile).write_bytes(encrypt(pathlib.Path(a.infile).read_bytes(), pub))
    else:
        priv = load_private_key(pathlib.Path(a.priv).read_bytes())
        pathlib.Path(a.outfile).write_bytes(decrypt(pathlib.Path(a.infile).read_bytes(), priv))
