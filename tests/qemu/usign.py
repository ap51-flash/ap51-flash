#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Key blocks, signature blocks and signed CE01 images for flashit.

Every block and every entry in a block starts with a big endian header
(u16 type, u16 version, u32 length), followed by length bytes of data.

* key block: RSA key entries. Each holds the public key in the form the
  boot loader uses for its Montgomery multiplication:
  u32 bits, u32 n0inv, u64 exponent, modulus[bits / 8], rr[bits / 8]
* signature block: RSA-SHA256 entries, each a PKCS #1 v1.5 signature

The boot loader keeps the key block in flash. A signed CE01 image holds a
signature block "<name>.sig" for each fwupgrade.cfg* file in it.
"""

import argparse
import hashlib
import struct
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

BLOCK_KEYS = 0
BLOCK_SIGNATURES = 1
BLOCK_V1 = 1
KEY_RSA = 0
KEY_RSA_V1 = 1
SIGNATURE_RSA_SHA256 = 0
SIGNATURE_RSA_SHA256_V1 = 1

RSA_MIN_BITS = 2048
RSA_MAX_BITS = 4096

CE01_MAGIC = b"CE01"
CE01_HDR_SIZE = 64 * 1024
CE01_TYPE_SIZE = 32
CE01_NAME_SIZE = 32
CE01_ENTRY_SIZE = 72
CFG_PREFIX = "fwupgrade.cfg"
SIG_SUFFIX = ".sig"


class UsignError(Exception):
    pass


def tlv(type_, version, data):
    return struct.pack(">HHI", type_, version, len(data)) + data


def rsa_key_entry(pub):
    """Key entry for an RSA public key."""
    numbers = pub.public_numbers()
    n, e = numbers.n, numbers.e
    bits = n.bit_length()
    if bits % 32 or not RSA_MIN_BITS <= bits <= RSA_MAX_BITS:
        raise UsignError(f"unsupported RSA key size {bits}")

    size = bits // 8
    n0inv = -pow(n, -1, 1 << 32) % (1 << 32)
    rr = pow(1 << bits, 2, n)
    data = struct.pack(">IIQ", bits, n0inv, e)
    data += n.to_bytes(size, "big") + rr.to_bytes(size, "big")
    return tlv(KEY_RSA, KEY_RSA_V1, data)


def key_block(pubs):
    return tlv(BLOCK_KEYS, BLOCK_V1, b"".join(rsa_key_entry(p) for p in pubs))


def signature_block(data, keys):
    """Signature block with one RSA-SHA256 signature per private key."""
    sigs = b""
    for key in keys:
        sig = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        sigs += tlv(SIGNATURE_RSA_SHA256, SIGNATURE_RSA_SHA256_V1, sig)
    return tlv(BLOCK_SIGNATURES, BLOCK_V1, sigs)


def load_public_key(path):
    """RSA public key from a PEM or DER certificate, public or private key."""
    with open(path, "rb") as f:
        raw = f.read()

    loaders = (
        lambda d: x509.load_pem_x509_certificate(d).public_key(),
        lambda d: x509.load_der_x509_certificate(d).public_key(),
        serialization.load_pem_public_key,
        serialization.load_der_public_key,
        lambda d: serialization.load_pem_private_key(d, None).public_key(),
        lambda d: serialization.load_der_private_key(d, None).public_key(),
    )
    for loader in loaders:
        try:
            key = loader(raw)
        except (ValueError, TypeError):
            continue
        if isinstance(key, rsa.RSAPublicKey):
            return key
        raise UsignError(f"{path}: not an RSA key")
    raise UsignError(f"{path}: no certificate or key found")


def load_private_key(path):
    with open(path, "rb") as f:
        raw = f.read()

    for loader in (
        serialization.load_pem_private_key,
        serialization.load_der_private_key,
    ):
        try:
            key = loader(raw, None)
        except (ValueError, TypeError):
            continue
        if isinstance(key, rsa.RSAPrivateKey):
            return key
        raise UsignError(f"{path}: not an RSA private key")
    raise UsignError(f"{path}: no private key found")


class Ce01Image:
    """CE01 container: a 64 KiB header with a file table, then the files.

    The header is "CE01", the device type (32 bytes), the number of files
    ("%02x") and one entry per file ("%-32s%08x%32s": name, size, MD5).
    """

    def __init__(self, type_=b"", files=()):
        self.type = type_
        self.files = list(files)

    @classmethod
    def parse(cls, data):
        if len(data) < CE01_HDR_SIZE or data[:4] != CE01_MAGIC:
            raise UsignError("not a CE01 image")

        type_ = data[4 : 4 + CE01_TYPE_SIZE]
        pos = 4 + CE01_TYPE_SIZE
        try:
            count = int(data[pos : pos + 2], 16)
        except ValueError as e:
            raise UsignError("invalid number of files") from e
        pos += 2

        entries = []
        for _ in range(count):
            if pos + CE01_ENTRY_SIZE > CE01_HDR_SIZE:
                raise UsignError("file table exceeds the header")
            entry = data[pos : pos + CE01_ENTRY_SIZE].decode("ascii", "replace")
            try:
                size = int(entry[32:40], 16)
            except ValueError as e:
                raise UsignError(f"invalid size in {entry!r}") from e
            entries.append((entry[:32].strip(), size, entry[40:].strip().lower()))
            pos += CE01_ENTRY_SIZE

        files = []
        pos = CE01_HDR_SIZE
        for name, size, md5 in entries:
            content = data[pos : pos + size]
            if len(content) != size:
                raise UsignError(f"{name} exceeds the image")
            if hashlib.md5(content).hexdigest() != md5:
                raise UsignError(f"MD5 sum of {name} doesn't match")
            files.append((name, content))
            pos += size

        return cls(type_, files)

    def build(self):
        if len(self.files) > 0xFF:
            raise UsignError("too many files")

        type_ = self.type[:CE01_TYPE_SIZE].ljust(CE01_TYPE_SIZE, b" ")
        hdr = CE01_MAGIC + type_ + f"{len(self.files):02x}".encode()
        for name, content in self.files:
            if len(name) > CE01_NAME_SIZE or not name or " " in name:
                raise UsignError(f"invalid file name {name!r}")
            md5 = hashlib.md5(content).hexdigest()
            hdr += f"{name:<32}{len(content):08x}{md5:>32}".encode()
        if len(hdr) > CE01_HDR_SIZE:
            raise UsignError("file table exceeds the header")

        return hdr.ljust(CE01_HDR_SIZE, b"\0") + b"".join(c for _, c in self.files)

    def sign(self, keys):
        """Add a signature block for each fwupgrade.cfg* file.

        Signatures that already exist for these files are replaced. They
        are added at the end of the image.
        """
        cfgs = [
            (name, content)
            for name, content in self.files
            if name.startswith(CFG_PREFIX) and not name.endswith(SIG_SUFFIX)
        ]
        if not cfgs:
            raise UsignError(f"no {CFG_PREFIX}* in the image")
        sigs = {name + SIG_SUFFIX: signature_block(c, keys) for name, c in cfgs}
        self.files = [(n, c) for n, c in self.files if n not in sigs]
        self.files += sigs.items()


def cmd_keyblock(args):
    block = key_block(load_public_key(p) for p in args.keys)
    with open(args.output, "wb") as f:
        f.write(block)


def cmd_sign(args):
    with open(args.input, "rb") as f:
        data = f.read()
    block = signature_block(data, [load_private_key(p) for p in args.keys])
    with open(args.output, "wb") as f:
        f.write(block)


def cmd_sign_ce01(args):
    with open(args.input, "rb") as f:
        image = Ce01Image.parse(f.read())
    image.sign([load_private_key(p) for p in args.keys])
    with open(args.output, "wb") as f:
        f.write(image.build())


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keyblock", help="export public keys as key block")
    p.add_argument("output")
    p.add_argument("keys", nargs="+", metavar="key", help="certificate or key")
    p.set_defaults(func=cmd_keyblock)

    p = sub.add_parser("sign", help="create a signature block for a file")
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("keys", nargs="+", metavar="key", help="RSA private key")
    p.set_defaults(func=cmd_sign)

    p = sub.add_parser("sign-ce01", help="sign the fwupgrade.cfg* of a CE01 image")
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("keys", nargs="+", metavar="key", help="RSA private key")
    p.set_defaults(func=cmd_sign_ce01)

    args = parser.parse_args()
    try:
        args.func(args)
    except (OSError, UsignError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
