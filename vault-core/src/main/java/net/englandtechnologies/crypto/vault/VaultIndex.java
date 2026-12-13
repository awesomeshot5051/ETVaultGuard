package net.englandtechnologies.crypto.vault;

import com.google.crypto.tink.subtle.AesGcmJce;
import com.google.crypto.tink.subtle.Hkdf;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * The vault's folder tree in one encrypted file.
 *
 * <pre>
 * "ETVI" | version (1 byte, =1) | revision (8) | sealed
 * sealed = nonce (12) || AES-256-GCM ciphertext || tag (16)
 * </pre>
 *
 * <p>The key is {@code HKDF-SHA256(vaultKey, info "etvg-index-v1")}. The associated data is the label
 * {@code etvg-index-v1} followed by the user id, the vault key version and the revision, each length-prefixed (the
 * same layout as every other associated data in this package). So an index cannot be moved to another account or
 * vault key generation, and the revision in the clear cannot be edited without the tag failing.</p>
 *
 * <p>The plaintext is {@code count (4) | entries | zero padding}, padded to a multiple of 4 KiB, so the exact
 * number of entries is not visible. Every length is checked against a limit before anything is allocated, so a
 * hostile file cannot make the reader reserve a large buffer.</p>
 *
 * <p><b>Rollback.</b> The revision rises with every save, but nothing outside the file remembers it, so an older
 * valid index can be put back by whoever can write to the vault folder (see docs/CRYPTO.md, known limits).</p>
 */
public final class VaultIndex {

    public static final int FORMAT_VERSION = 1;
    public static final int MAX_ENTRIES = 250_000;
    /** Longest index file the reader will look at. Far above what {@link #MAX_ENTRIES} entries need. */
    public static final long MAX_FILE_BYTES = 192L * 1024 * 1024;
    static final int PAD_TO = 4096;
    private static final byte[] MAGIC = "ETVI".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] INFO = "etvg-index-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_SALT = new byte[0];
    private static final int HEADER_BYTES = 4 + 1 + 8;

    /**
     * @param revision the index's revision (rises with every save)
     * @param entries  the entries, in the order they were saved
     */
    public record Loaded(long revision, List<VaultEntry> entries) {
        public Loaded {
            entries = List.copyOf(entries);
        }
    }

    private VaultIndex() {
    }

    /**
     * Encrypts the tree.
     *
     * @param revision the revision to store (the caller makes it one more than the one it loaded)
     * @return the bytes of the index file
     * @throws IllegalArgumentException if there are too many entries, an id repeats, or a name or type is too long
     */
    public static byte[] seal(UUID userId, VaultKey vaultKey, int vaultKeyVersion, long revision, List<VaultEntry> entries) {
        if (entries.size() > MAX_ENTRIES) {
            throw new IllegalArgumentException("The vault has more than " + MAX_ENTRIES + " entries.");
        }
        byte[] plain = null;
        byte[] vk = vaultKey.copyBytes();
        byte[] key = null;
        try {
            plain = pad(encodeEntries(entries));
            key = Hkdf.computeHkdf("HmacSha256", vk, NO_SALT, INFO, 32);
            byte[] sealed = new AesGcmJce(key).encrypt(plain, aad(userId, vaultKeyVersion, revision));
            ByteBuffer file = ByteBuffer.allocate(HEADER_BYTES + sealed.length);
            file.put(MAGIC).put((byte) FORMAT_VERSION).putLong(revision).put(sealed);
            return file.array();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Sealing the vault index failed.", e);
        } finally {
            Arrays.fill(vk, (byte) 0);
            if (key != null) {
                Arrays.fill(key, (byte) 0);
            }
            if (plain != null) {
                Arrays.fill(plain, (byte) 0);
            }
        }
    }

    /**
     * Decrypts and checks an index file.
     *
     * @throws VaultException MALFORMED for a file that is not an index or whose content is impossible, UNSUPPORTED for
     *                        a newer version, AUTHENTICATION_FAILED for a wrong key, another account, or a changed file
     */
    public static Loaded open(UUID userId, VaultKey vaultKey, int vaultKeyVersion, byte[] file) {
        if (file.length < HEADER_BYTES + 12 + 16 || file.length > MAX_FILE_BYTES) {
            throw new VaultException(VaultException.Kind.MALFORMED, "The vault index has an impossible size.");
        }
        ByteBuffer in = ByteBuffer.wrap(file);
        byte[] magic = new byte[MAGIC.length];
        in.get(magic);
        if (!Arrays.equals(magic, MAGIC)) {
            throw new VaultException(VaultException.Kind.MALFORMED, "This is not a vault index.");
        }
        int version = in.get() & 0xff;
        if (version != FORMAT_VERSION) {
            throw new VaultException(VaultException.Kind.UNSUPPORTED,
                    "The vault index uses version " + version + ". A newer version of the program is needed.");
        }
        long revision = in.getLong();
        byte[] sealed = new byte[in.remaining()];
        in.get(sealed);
        byte[] vk = vaultKey.copyBytes();
        byte[] key = null;
        byte[] plain = null;
        try {
            key = Hkdf.computeHkdf("HmacSha256", vk, NO_SALT, INFO, 32);
            plain = new AesGcmJce(key).decrypt(sealed, aad(userId, vaultKeyVersion, revision));
            return new Loaded(revision, decodeEntries(plain));
        } catch (GeneralSecurityException e) {
            throw new VaultException(VaultException.Kind.AUTHENTICATION_FAILED,
                    "The vault index did not open. The key is wrong or the file was changed.", e);
        } finally {
            Arrays.fill(vk, (byte) 0);
            if (key != null) {
                Arrays.fill(key, (byte) 0);
            }
            if (plain != null) {
                Arrays.fill(plain, (byte) 0);
            }
        }
    }

    // ------------------------------------------------------------------ encoding

    static byte[] aad(UUID userId, int vaultKeyVersion, long revision) {
        return Aad.build("etvg-index-v1", Aad.uuid(userId), Aad.integer(vaultKeyVersion), Aad.longValue(revision));
    }

    private static byte[] encodeEntries(List<VaultEntry> entries) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bytes);
            out.writeInt(entries.size());
            Set<UUID> seen = new HashSet<>();
            for (VaultEntry e : entries) {
                if (!seen.add(e.id())) {
                    throw new IllegalArgumentException("An entry id appears twice.");
                }
                out.writeLong(e.id().getMostSignificantBits());
                out.writeLong(e.id().getLeastSignificantBits());
                out.writeByte(e.type().code());
                out.writeLong(e.parentId().getMostSignificantBits());
                out.writeLong(e.parentId().getLeastSignificantBits());
                out.writeLong(e.contentId().getMostSignificantBits());
                out.writeLong(e.contentId().getLeastSignificantBits());
                out.writeLong(e.size());
                out.writeLong(e.modifiedMillis());
                out.writeLong(e.trashedAtMillis());
                text(out, e.name(), FileMetadata.MAX_NAME_BYTES, "name", true);
                text(out, e.mimeType(), FileMetadata.MAX_MIME_BYTES, "MIME type", false);
            }
            out.flush();
            return bytes.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static List<VaultEntry> decodeEntries(byte[] plain) {
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain));
            int count = in.readInt();
            if (count < 0 || count > MAX_ENTRIES) {
                throw malformed();
            }
            List<VaultEntry> entries = new ArrayList<>(Math.min(count, 1024));
            Set<UUID> seen = new HashSet<>();
            for (int i = 0; i < count; i++) {
                UUID id = new UUID(in.readLong(), in.readLong());
                VaultEntry.Type type = VaultEntry.Type.fromCode(in.readUnsignedByte());
                UUID parent = new UUID(in.readLong(), in.readLong());
                UUID content = new UUID(in.readLong(), in.readLong());
                long size = in.readLong();
                long modified = in.readLong();
                long trashed = in.readLong();
                String name = readText(in, FileMetadata.MAX_NAME_BYTES);
                String mime = readText(in, FileMetadata.MAX_MIME_BYTES);
                if (name.isEmpty() || size < 0 || trashed < 0 || id.equals(VaultEntry.ROOT) || !seen.add(id)) {
                    throw malformed();
                }
                entries.add(new VaultEntry(id, type, parent, name, content, size, modified, mime, trashed));
            }
            // Everything after the entries must be the zero padding, and nothing else.
            byte[] rest = in.readAllBytes();
            for (byte b : rest) {
                if (b != 0) {
                    throw malformed();
                }
            }
            return entries;
        } catch (EOFException e) {
            throw new VaultException(VaultException.Kind.MALFORMED, "The vault index is cut short.", e);
        } catch (IOException e) {
            throw new VaultException(VaultException.Kind.MALFORMED, "The vault index is malformed.", e);
        }
    }

    private static VaultException malformed() {
        return new VaultException(VaultException.Kind.MALFORMED, "The vault index is malformed.");
    }

    private static void text(DataOutputStream out, String value, int max, String what, boolean required) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > max || (required && bytes.length == 0)) {
            throw new IllegalArgumentException("The " + what + " must be 1 to " + max + " bytes.");
        }
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static String readText(DataInputStream in, int max) throws IOException {
        int length = in.readInt();
        if (length < 0 || length > max) {
            throw malformed();
        }
        byte[] bytes = new byte[length];
        in.readFully(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static byte[] pad(byte[] payload) {
        int size = ((payload.length + PAD_TO - 1) / PAD_TO) * PAD_TO;
        return Arrays.copyOf(payload, Math.max(size, PAD_TO));
    }
}
