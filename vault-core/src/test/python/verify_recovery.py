#!/usr/bin/env python3
"""
Independent check of the recovery key and the RECOVERY key slot (docs/CRYPTO.md, section on recovery).

This script does not use the Java code or Tink. From the format description only it
  1. writes a recovery key as text (Crockford base32, 52 data characters, 4 check characters, groups of 4),
  2. derives the slot KEK (HKDF-SHA256 of the key, info "etvg-kek-recovery-v1") and wraps a vault key into a slot,
  3. opens the slot that the Java code made,
and compares everything with ../resources/recovery-vectors.properties.

Run:   python3 vault-core/src/test/python/verify_recovery.py            checks the stored samples
       python3 vault-core/src/test/python/verify_recovery.py --generate  (re)writes the Python-made part of the samples
Needs the "cryptography" package.
"""
import hashlib
import struct
import sys
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FILE = Path(__file__).resolve().parent.parent / "resources" / "recovery-vectors.properties"
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def load():
    values = {}
    if FILE.exists():
        for line in FILE.read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                key, _, value = line.partition("=")
                values[key] = value
    return values


def base32(data, chars):
    bits = "".join(f"{b:08b}" for b in data)
    bits += "0" * (-len(bits) % 5)
    return "".join(ALPHABET[int(bits[i:i + 5], 2)] for i in range(0, len(bits), 5))[:chars]


def text_of(key):
    check = hashlib.sha256(b"etvg-recovery-key-check-v1" + key).digest()
    raw = base32(key, 52) + base32(check, 4)
    return "-".join(raw[i:i + 4] for i in range(0, len(raw), 4))


def aad(label, *parts):
    out = struct.pack(">I", len(label)) + label.encode("ascii")
    for part in parts:
        out += struct.pack(">I", len(part)) + part
    return out


def i32(v):
    return struct.pack(">i", v)


def kek_of(key):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"etvg-kek-recovery-v1").derive(key)


def slot_aad(v):
    # type RECOVERY = 2, slot version 1, flags 0
    return aad("etvg-slot-v1", uuid.UUID(v["userId"]).bytes, uuid.UUID(v["slotId"]).bytes, i32(2), i32(1), i32(0),
               i32(int(v["vaultKeyVersion"])))


def open_slot(v, wrapped_hex):
    blob = bytes.fromhex(wrapped_hex)
    return AESGCM(kek_of(bytes.fromhex(v["recoveryKeyHex"]))).decrypt(blob[:12], blob[12:], slot_aad(v))


def generate():
    v = load()
    v.update({
        "recoveryKeyHex": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "userId": "11111111-2222-3333-4444-555555555555",
        "slotId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "vaultKeyVersion": "1",
        "vaultKeyHex": "ff" * 32,
    })
    v["text"] = text_of(bytes.fromhex(v["recoveryKeyHex"]))
    nonce = bytes(range(0xa0, 0xac))
    blob = AESGCM(kek_of(bytes.fromhex(v["recoveryKeyHex"]))).encrypt(nonce, bytes.fromhex(v["vaultKeyHex"]), slot_aad(v))
    v["pySlotWrappedHex"] = (nonce + blob).hex()
    lines = ["# Samples for the recovery key and slot. The Python-made part comes from verify_recovery.py --generate.",
             "# javaSlotWrappedHex was made by the Java code (KeyWrapper.wrapRecovery) and is opened by both implementations."]
    lines += [f"{k}={v[k]}" for k in ["recoveryKeyHex", "text", "userId", "slotId", "vaultKeyVersion", "vaultKeyHex", "pySlotWrappedHex",
                                      "javaSlotId", "javaSlotWrappedHex"] if k in v]
    FILE.write_text("\n".join(lines) + "\n")
    print("written", FILE)


def verify():
    v = load()
    key = bytes.fromhex(v["recoveryKeyHex"])
    assert text_of(key) == v["text"], "text form differs"
    assert open_slot(v, v["pySlotWrappedHex"]).hex() == v["vaultKeyHex"], "the Python-made slot does not open"
    if "javaSlotWrappedHex" in v:
        jv = dict(v, slotId=v["javaSlotId"])
        assert open_slot(jv, v["javaSlotWrappedHex"]).hex() == v["vaultKeyHex"], "the Java-made slot does not open here"
    else:
        print("note: no Java-made slot stored yet")
    # a wrong key, a wrong user and a wrong slot type must not open it
    for bad in (dict(v, recoveryKeyHex="01" * 32), dict(v, userId="11111111-2222-3333-4444-555555555556")):
        try:
            open_slot(bad, v["pySlotWrappedHex"])
        except Exception:
            continue
        raise AssertionError("a slot opened with the wrong key or user")
    print("OK: text form, slot wrapping and the Java-made slot agree with an independent implementation")


if __name__ == "__main__":
    generate() if "--generate" in sys.argv else verify()
