package net.englandtechnologies.crypto.vault;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;

/**
 * The part of an encrypted file that comes before the content:
 *
 * <pre>
 * "ETVG" | formatVersion (1 byte) | fileId (16) | vaultKeyVersion (4)
 *        | wrappedDek length (4) | wrappedDek | encMetadata length (4) | encMetadata
 * </pre>
 *
 * <p>The server stores the header apart from the body, so a new vault key generation can re-wrap
 * data keys without moving file bodies. Lengths are checked against fixed limits before anything is
 * allocated, so a hostile header cannot make the client reserve huge buffers.</p>
 *
 * @param fileId          random id of the file, bound into every layer of its encryption
 * @param vaultKeyVersion generation of the vault key that wraps the data key
 * @param wrappedDek      the data key encrypted under the vault key
 * @param encMetadata     the encrypted {@link FileMetadata}
 */
public record FileHeader(UUID fileId, int vaultKeyVersion, byte[] wrappedDek, byte[] encMetadata) {

    public static final int FORMAT_VERSION = 1;
    private static final byte[] MAGIC = "ETVG".getBytes(StandardCharsets.US_ASCII);
    static final int MAX_WRAPPED_DEK = 256;
    /** Largest encrypted metadata: the largest plaintext plus the 12 byte nonce and 16 byte tag. */
    static final int MAX_ENC_METADATA = FileMetadata.MAX_ENCODED_BYTES + 28;

    public FileHeader {
        Objects.requireNonNull(fileId, "fileId");
        Objects.requireNonNull(wrappedDek, "wrappedDek");
        Objects.requireNonNull(encMetadata, "encMetadata");
        wrappedDek = wrappedDek.clone();
        encMetadata = encMetadata.clone();
    }

    @Override
    public byte[] wrappedDek() {
        return wrappedDek.clone();
    }

    @Override
    public byte[] encMetadata() {
        return encMetadata.clone();
    }

    /**
     * @return the exact bytes of the header. The encoding is canonical, so reading and encoding again
     * gives the same bytes.
     */
    public byte[] encode() {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bytes);
            out.write(MAGIC);
            out.writeByte(FORMAT_VERSION);
            out.writeLong(fileId.getMostSignificantBits());
            out.writeLong(fileId.getLeastSignificantBits());
            out.writeInt(vaultKeyVersion);
            out.writeInt(wrappedDek.length);
            out.write(wrappedDek);
            out.writeInt(encMetadata.length);
            out.write(encMetadata);
            out.flush();
            return bytes.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Writes {@link #encode()} to the stream. The stream is not closed.
     */
    public void writeTo(OutputStream out) throws IOException {
        out.write(encode());
    }

    /**
     * Reads a header and leaves the stream positioned at the first byte after it. Reads exactly the
     * header's bytes and no more.
     *
     * @throws VaultException MALFORMED for bad magic, impossible lengths or a short stream; UNSUPPORTED for an
     *                        unknown format version
     * @throws IOException    if the stream itself fails
     */
    public static FileHeader readFrom(InputStream source) throws IOException {
        DataInputStream in = new DataInputStream(source);
        try {
            byte[] magic = new byte[MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(magic, MAGIC)) {
                throw new VaultException(VaultException.Kind.MALFORMED, "This is not an ETVaultGuard encrypted file.");
            }
            int version = in.readUnsignedByte();
            if (version != FORMAT_VERSION) {
                throw new VaultException(VaultException.Kind.UNSUPPORTED,
                        "This file uses format version " + version + ". A newer version of the program is needed.");
            }
            UUID fileId = new UUID(in.readLong(), in.readLong());
            int keyVersion = in.readInt();
            byte[] dek = chunk(in, MAX_WRAPPED_DEK);
            byte[] meta = chunk(in, MAX_ENC_METADATA);
            return new FileHeader(fileId, keyVersion, dek, meta);
        } catch (EOFException e) {
            throw new VaultException(VaultException.Kind.MALFORMED, "The file header is incomplete.", e);
        }
    }

    private static byte[] chunk(DataInputStream in, int max) throws IOException {
        int length = in.readInt();
        if (length < 0 || length > max) {
            throw new VaultException(VaultException.Kind.MALFORMED, "The file header is malformed.");
        }
        byte[] bytes = new byte[length];
        in.readFully(bytes);
        return bytes;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof FileHeader h && fileId.equals(h.fileId) && vaultKeyVersion == h.vaultKeyVersion
                && Arrays.equals(wrappedDek, h.wrappedDek) && Arrays.equals(encMetadata, h.encMetadata);
    }

    @Override
    public int hashCode() {
        return Objects.hash(fileId, vaultKeyVersion, Arrays.hashCode(wrappedDek), Arrays.hashCode(encMetadata));
    }

    @Override
    public String toString() {
        return "FileHeader[fileId=" + fileId + ", keyVersion=" + vaultKeyVersion + "]";
    }
}
