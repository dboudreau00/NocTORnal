"""The download archive: a ZIP under the public password, written without a ZIP library."""
from __future__ import annotations

import secrets
import struct
import zlib

from noctornal_api.samples.constants import (
    ARCHIVE_PASSWORD,
)

#: Traditional PKWARE ("ZipCrypto") key schedule. Not a security
#: primitive here and not treated as one -- see `archive()`.
_ZC_KEYS = (0x12345678, 0x23456789, 0x34567890)


#: The standard CRC-32 table, derived rather than pasted so it cannot be
#: subtly wrong in a way nobody reads.
_ZC_TABLE = []


for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (0xEDB88320 ^ (_c >> 1)) if (_c & 1) else (_c >> 1)
    _ZC_TABLE.append(_c)


def _zc_crc32(byte: int, crc: int) -> int:
    return (crc >> 8) ^ _ZC_TABLE[(crc ^ byte) & 0xFF]


class _ZipCrypto:
    """The traditional ZIP cipher, for the `infected` convention.

    This is not confidentiality and is not part of any security control: ZipCrypto falls to a
    known-plaintext attack, and the password is printed in the archive comment and a response header. It
    has two mechanical jobs (docs/11): an interlock, so a live binary cannot be double-clicked out of a
    file manager, and an opaque container, so the lab's own endpoint protection and mail gateway do not
    quarantine the sample in transit. Confidentiality comes from the access gate and the envelope
    encryption at rest.

    Written out because Python's `zipfile` cannot write encrypted entries (`setpassword()` is
    decrypt-only). The tests round-trip it through Python's own decryptor to prove it is the real format.
    """

    def __init__(self, password: bytes):
        self.k = list(_ZC_KEYS)
        for byte in password:
            self._update(byte)

    def _update(self, byte: int) -> None:
        k0, k1, k2 = self.k
        k0 = _zc_crc32(byte, k0)
        k1 = (k1 + (k0 & 0xFF)) & 0xFFFFFFFF
        k1 = (k1 * 134775813 + 1) & 0xFFFFFFFF
        k2 = _zc_crc32(k1 >> 24, k2)
        self.k = [k0, k1, k2]

    def _stream_byte(self) -> int:
        temp = (self.k[2] | 2) & 0xFFFF
        return ((temp * (temp ^ 1)) >> 8) & 0xFF

    def encrypt(self, plain: bytes) -> bytes:
        out = bytearray(len(plain))
        for i, byte in enumerate(plain):
            out[i] = byte ^ self._stream_byte()
            self._update(byte)
        return bytes(out)


def archive(data: bytes, sha256_hex: str,
            password: bytes = ARCHIVE_PASSWORD, *, what: str = "sample") -> bytes:
    """Wrap the sample in an encrypted ZIP so it cannot be double-clicked into running.

    Named for its hash, never its original filename: the name is attacker-controlled and the archive is the
    last place it should reappear. The archive comment states what the password is worth, because the
    commonest mistake with this convention is treating it as confidentiality.

    `what` names the contents in that comment: "sample" for the Lab, "exhibit" for attacker markup served
    through the sample origin, which leaves in this same archive so a captured page cannot be opened into a
    browser by a double-click. The entry stays `<sha256>.bin` for both: an `.html` entry is exactly the
    double-click this archive exists to stop.

    The entry must really be encrypted (invariant 10: the binary is only ever an *encrypted* archive
    download), and `zipfile` can only decrypt, so the ZIP is built by hand (see `_ZipCrypto`). The fields
    that matter and are easy to get wrong:

    - flag bit 0 set (encrypted), and bit 3 not set: with a data descriptor the check byte comes from the
      mod-time instead of the CRC, and readers disagree about which;
    - the 12-byte encryption header's last byte must equal the high byte of the entry's CRC-32, which is
      how a reader recognises a wrong password;
    - the CRC is over the plaintext, the sizes are of the encrypted stream, and compression happens before
      encryption.
    """
    name = f"{sha256_hex}.bin".encode("ascii")
    crc = zlib.crc32(data) & 0xFFFFFFFF
    deflated = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = deflated.compress(data) + deflated.flush()

    cipher = _ZipCrypto(password)
    # Eleven random bytes and the CRC check byte. `secrets` rather than
    # `random`: the header is not a secret, but a predictable one makes a
    # known-plaintext attack on a weak cipher completely free, and there is
    # no reason to hand that over.
    header = bytearray(secrets.token_bytes(11))
    header.append((crc >> 24) & 0xFF)
    payload = cipher.encrypt(bytes(header)) + cipher.encrypt(body)

    # Fixed timestamp: the archive is content-addressed, and a wall-clock
    # mod-time would make two archives of identical bytes differ.
    dos_time, dos_date = 0, 0x21          # 1980-01-01, the DOS epoch
    flags = 0x0001                        # bit 0: encrypted. NOT bit 3.
    local = struct.pack(
        "<IHHHHHIIIHH", 0x04034B50, 20, flags, 8, dos_time, dos_date,
        crc, len(payload), len(data), len(name), 0) + name
    central = struct.pack(
        "<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, flags, 8, dos_time,
        dos_date, crc, len(payload), len(data), len(name), 0, 0, 0, 0,
        0, 0) + name
    comment = (
        b"NocTORnal " + what.encode("ascii") + b". Password: infected. "
        b"This password prevents "
        b"accidental execution and stops scanners eating the file. It is "
        b"PUBLIC and provides NO confidentiality. Handle under the "
        b"classification this was released at."
    )
    offset = len(local) + len(payload)
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central),
                      offset, len(comment))
    return local + payload + central + end + comment
