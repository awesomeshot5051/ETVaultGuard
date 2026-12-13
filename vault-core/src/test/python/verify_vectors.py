#!/usr/bin/env python3
"""
Independent check of the vault formats.

This script does not use the Java code or Tink. It reads the stored samples in
../resources/format-vectors.properties and, from the format description in docs/CRYPTO.md only:

  1. derives the slot KEK from encKey (HKDF-SHA256, info "etvg-kek-password-v1") and unwraps the slot
  2. unwraps the file's data key with the vault key, decrypts the metadata, and decrypts the content
     (AES-256-GCM-HKDF streaming, segment size 1 MiB)
  3. opens the vault index (the encrypted folder tree) and checks the entries

If it prints OK, two separate implementations agree, so the format does not depend on a mistake that
the Java code and its own tests share.

Needs the "cryptography" package:  python3 -m pip install cryptography
Run:                               python3 vault-core/src/test/python/verify_vectors.py
"""
import struct
import sys
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SEGMENT = 1024 * 1024  # ciphertext segment size of the streaming format


def load(path):
    values = {}
    for line in path.read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            key, _, value = line.partition("=")
            values[key] = value
    return values


def hkdf(ikm, info, length, salt=None):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def aad(label, *parts):
    """Label and every part, each with a 4 byte big endian length in front."""
    out = struct.pack(">I", len(label)) + label.encode("ascii")
    for part in parts:
        out += struct.pack(">I", len(part)) + part
    return out


def i32(value):
    return struct.pack(">i", value)


def gcm_open(key, blob, associated):
    """Wrapping format: nonce (12) || ciphertext || tag (16)."""
    return AESGCM(key).decrypt(blob[:12], blob[12:], associated)


def unwrap_slot(v):
    user = uuid.UUID(v["userId"]).bytes
    slot_id = uuid.UUID(v["slotId"]).bytes
    kek = hkdf(bytes.fromhex(v["encKeyHex"]), b"etvg-kek-password-v1", 32)
    # type PASSWORD = 1, slot version 1, flags 0
    associated = aad("etvg-slot-v1", user, slot_id, i32(1), i32(1), i32(0), i32(int(v["slotVaultKeyVersion"])))
    return gcm_open(kek, bytes.fromhex(v["slotWrappedHex"]), associated)


def read_header(data):
    if data[:4] != b"ETVG":
        raise ValueError("bad magic")
    if data[4] != 1:
        raise ValueError("unknown format version")
    pos = 5
    file_id = data[pos:pos + 16]; pos += 16
    key_version = struct.unpack(">i", data[pos:pos + 4])[0]; pos += 4
    n = struct.unpack(">i", data[pos:pos + 4])[0]; pos += 4
    wrapped_dek = data[pos:pos + n]; pos += n
    n = struct.unpack(">i", data[pos:pos + 4])[0]; pos += 4
    enc_meta = data[pos:pos + n]; pos += n
    return file_id, key_version, wrapped_dek, enc_meta, pos


def read_metadata(plain):
    if plain[0] != 1:
        raise ValueError("unknown metadata version")
    pos = 1
    texts = []
    for _ in range(3):
        n = struct.unpack(">i", plain[pos:pos + 4])[0]; pos += 4
        texts.append(plain[pos:pos + n].decode("utf-8")); pos += n
    size, modified = struct.unpack(">qq", plain[pos:pos + 16])
    assert pos + 16 == len(plain)
    return {"name": texts[0], "path": texts[1], "mime": texts[2], "size": size, "modified": modified}


def decrypt_stream(dek, body, associated):
    """
    AES-256-GCM-HKDF streaming (the format Tink uses). The stream starts with a header: 1 length byte
    (40), a 32 byte random salt and a 7 byte random nonce prefix. The 32 byte key is
    HKDF-SHA256(ikm=dek, salt=salt, info=associated data). Segment n is AES-GCM with
    nonce = prefix || n (4 bytes, big endian) || last-segment flag (1 byte) and no associated data.
    The first segment is shorter by the header's length, so every segment ends on a 1 MiB boundary.
    """
    header_length = body[0]
    assert header_length == 1 + 32 + 7, header_length
    salt = body[1:33]
    nonce_prefix = body[33:40]
    key = hkdf(dek, associated, 32, salt=salt)
    aes = AESGCM(key)
    out = b""
    pos = header_length
    first_size = SEGMENT - header_length
    index = 0
    while True:
        size = first_size if index == 0 else SEGMENT
        chunk = body[pos:pos + size]
        last = pos + size >= len(body)
        nonce = nonce_prefix + struct.pack(">I", index) + (b"\x01" if last else b"\x00")
        out += aes.decrypt(nonce, chunk, b"")
        pos += size
        index += 1
        if last:
            return out


def long_bytes(value):
    return struct.pack(">q", value)


def open_index(v, vault_key):
    """
    The index file is "ETVI" | version (1) | revision (8) | nonce (12) || ciphertext || tag (16). The key is
    HKDF-SHA256(vault key, info "etvg-index-v1"). The associated data is the label, the user id, the key version (4
    bytes) and the revision (8 bytes), each length-prefixed. The plaintext is count (4) followed by entries, then zeros.
    """
    data = bytes.fromhex(v["indexHex"])
    assert data[:4] == b"ETVI" and data[4] == 1
    revision = struct.unpack(">q", data[5:13])[0]
    assert revision == int(v["indexRevision"]), revision
    key = hkdf(vault_key, b"etvg-index-v1", 32)
    user = uuid.UUID(v["userId"]).bytes
    plain = gcm_open(key, data[13:], aad("etvg-index-v1", user, i32(int(v["indexKeyVersion"])), long_bytes(revision)))
    assert len(plain) % 4096 == 0, len(plain)
    pos = 0
    count = struct.unpack(">i", plain[pos:pos + 4])[0]; pos += 4
    entries = []
    for _ in range(count):
        entry_id = uuid.UUID(bytes=plain[pos:pos + 16]); pos += 16
        kind = plain[pos]; pos += 1
        parent = uuid.UUID(bytes=plain[pos:pos + 16]); pos += 16
        content = uuid.UUID(bytes=plain[pos:pos + 16]); pos += 16
        size, modified, trashed = struct.unpack(">qqq", plain[pos:pos + 24]); pos += 24
        texts = []
        for _ in range(2):
            n = struct.unpack(">i", plain[pos:pos + 4])[0]; pos += 4
            texts.append(plain[pos:pos + n].decode("utf-8")); pos += n
        entries.append((str(entry_id), kind, str(parent), str(content), size, modified, trashed, texts[0], texts[1]))
    assert plain[pos:] == bytes(len(plain) - pos), "padding must be zeros"
    return revision, entries


def main():
    root = Path(__file__).resolve().parent.parent / "resources" / "format-vectors.properties"
    v = load(root)

    vault_key = unwrap_slot(v)
    assert vault_key.hex() == v["vaultKeyHex"], "slot unwrapped to a different vault key"
    print("slot:  unwrapped, vault key matches")

    user = uuid.UUID(v["userId"]).bytes
    data = bytes.fromhex(v["fileHex"])
    file_id, key_version, wrapped_dek, enc_meta, body_start = read_header(data)

    dek = gcm_open(vault_key, wrapped_dek, aad("etvg-dek-v1", user, file_id, i32(key_version)))
    meta_key = hkdf(dek, b"etvg-meta-v1", 32)
    meta = read_metadata(gcm_open(meta_key, enc_meta, aad("etvg-meta-v1", file_id)))
    expected = {"name": v["fileName"], "path": v["filePath"], "mime": v["fileMime"],
                "size": int(v["fileSize"]), "modified": int(v["fileModifiedMillis"])}
    assert meta == expected, (meta, expected)
    print("file:  metadata decrypted and matches")

    plain = decrypt_stream(dek, data[body_start:], aad("etvg-content-v1", file_id, i32(1)))
    assert plain.decode("utf-8") == v["filePlaintext"], plain
    print("file:  content decrypted and matches")
    revision, entries = open_index(v, vault_key)
    zero = "00000000-0000-0000-0000-000000000000"
    a = "00000000-0000-0000-0000-0000000000"
    expected = [
        (a + "a1", 2, zero, zero, 0, 1700000000000, 0, "Docs", ""),
        (a + "a2", 1, a + "a1", a + "b2", 26, 1700000000000, 0, "a.txt", "text/plain"),
        (a + "a3", 1, zero, a + "b3", 1, 5, 1700000001000, "gone.txt", ""),
    ]
    assert entries == expected, entries
    print("index: opened, three entries match")
    print("OK: the Python implementation agrees with the stored Java samples")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("FAILED:", type(error).__name__, error)
        sys.exit(1)
