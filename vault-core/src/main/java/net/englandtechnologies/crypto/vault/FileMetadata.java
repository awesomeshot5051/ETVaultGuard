package net.englandtechnologies.crypto.vault;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * What the vault remembers about a file besides its content. It is encrypted before it leaves the
 * client, so the server never sees names, paths or sizes in the clear.
 *
 * <p>Every text has its own size limit ({@link #MAX_NAME_BYTES}, {@link #MAX_PATH_BYTES},
 * {@link #MAX_MIME_BYTES}) checked before anything is allocated, on writing and on reading.
 * The encoding is binary and versioned (no JSON library is needed in the core): a version byte,
 * then name, relative path and MIME type as length-prefixed UTF-8, then size and modified time as
 * 8 byte numbers.</p>
 *
 * @param name           file name without folders
 * @param relativePath   path inside the chosen folder using {@code /}, or empty for a single file
 * @param size           plaintext size in bytes
 * @param modifiedMillis last modified time, epoch milliseconds
 * @param mimeType       best guess of the content type, or empty
 */
public record FileMetadata(String name, String relativePath, long size, long modifiedMillis, String mimeType) {

    /** Longest name in UTF-8 bytes. File systems allow at most 255 bytes per name; this leaves room. */
    public static final int MAX_NAME_BYTES = 1024;
    /** Longest relative path in UTF-8 bytes. */
    public static final int MAX_PATH_BYTES = 32 * 1024;
    /** Longest MIME type in UTF-8 bytes. */
    public static final int MAX_MIME_BYTES = 256;
    /** Largest possible encoded metadata: the version byte, three length-prefixed texts and two longs. */
    static final int MAX_ENCODED_BYTES = 1 + (4 + MAX_NAME_BYTES) + (4 + MAX_PATH_BYTES) + (4 + MAX_MIME_BYTES) + 16;
    private static final int VERSION = 1;

    public FileMetadata {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(relativePath, "relativePath");
        Objects.requireNonNull(mimeType, "mimeType");
        if (size < 0) {
            throw new IllegalArgumentException("size must not be negative");
        }
    }

    byte[] encode() {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bytes);
            out.writeByte(VERSION);
            text(out, name, MAX_NAME_BYTES, "name");
            text(out, relativePath, MAX_PATH_BYTES, "path");
            text(out, mimeType, MAX_MIME_BYTES, "MIME type");
            out.writeLong(size);
            out.writeLong(modifiedMillis);
            out.flush();
            return bytes.toByteArray();
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    static FileMetadata decode(byte[] encoded) {
        if (encoded.length > MAX_ENCODED_BYTES) {
            throw new VaultException(VaultException.Kind.MALFORMED, "The file metadata is too large.");
        }
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(encoded));
            int version = in.readUnsignedByte();
            if (version != VERSION) {
                throw new VaultException(VaultException.Kind.UNSUPPORTED, "Unknown metadata version " + version + ".");
            }
            String name = text(in, MAX_NAME_BYTES);
            String path = text(in, MAX_PATH_BYTES);
            String mime = text(in, MAX_MIME_BYTES);
            long size = in.readLong();
            long modified = in.readLong();
            if (in.available() != 0 || size < 0) {
                throw new VaultException(VaultException.Kind.MALFORMED, "The file metadata is malformed.");
            }
            return new FileMetadata(name, path, size, modified, mime);
        } catch (IOException e) {
            throw new VaultException(VaultException.Kind.MALFORMED, "The file metadata is malformed.", e);
        }
    }

    private static void text(DataOutputStream out, String value, int max, String what) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > max) {
            throw new IllegalArgumentException("The " + what + " is longer than " + max + " bytes.");
        }
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static String text(DataInputStream in, int max) throws IOException {
        int length = in.readInt();
        if (length < 0 || length > max) {
            throw new VaultException(VaultException.Kind.MALFORMED, "The file metadata is malformed.");
        }
        byte[] bytes = new byte[length];
        in.readFully(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }
}
