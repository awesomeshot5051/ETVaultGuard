package net.englandtechnologies.crypto.vault;

import com.google.crypto.tink.subtle.AesGcmHkdfStreaming;
import com.google.crypto.tink.subtle.AesGcmJce;
import com.google.crypto.tink.subtle.Hkdf;

import java.io.BufferedOutputStream;
import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;

/**
 * Encrypts and decrypts one file.
 *
 * <ul>
 * <li>A random 32 byte data key (DEK) is made per file and wrapped under the vault key with
 * AES-256-GCM. Associated data: user id, file id, vault key version.</li>
 * <li>The metadata is encrypted with a key derived from the DEK ({@code etvg-meta-v1}). Associated
 * data: file id.</li>
 * <li>The content uses Tink's AES-256-GCM-HKDF streaming AEAD with 1 MiB segments, keyed by the DEK.
 * Associated data: file id and format version only. Nothing that changes when a data key is
 * re-wrapped is bound here, so a vault key rotation never has to re-encrypt a body. A body moved
 * from another file fails because every file has its own data key and id. The wrapped key, the key
 * version and the metadata are each authenticated by their own layer. The streaming format also
 * detects truncation and reordered segments.</li>
 * </ul>
 *
 * <p><b>Decrypting.</b> A segment is checked before it is released, but earlier segments have
 * already been passed to the output when a later one fails. So do not decrypt straight into a
 * file the user will see. Use {@link #decryptToFile}, which verifies everything in a scratch file
 * and puts the result in place only if it all verified. All keys made here are wiped.</p>
 */
public final class FileCrypto {

    /** Size of one ciphertext segment in the streaming format. */
    public static final int SEGMENT_BYTES = 1024 * 1024;

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] NO_SALT = new byte[0];
    private static final byte[] META_INFO = "etvg-meta-v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);

    private FileCrypto() {
    }

    /**
     * Encrypts a file into a header and a body written to two streams, which is how the server stores them.
     * Neither stream is closed. The body is complete (final segment written) when this returns.
     *
     * @param userId          the account's id
     * @param vaultKey        the unlocked vault key
     * @param vaultKeyVersion the generation of that key, bound into every layer
     * @param metadata        what to remember about the file
     * @param plain           the content, read to its end
     * @param headerOut       receives the header bytes
     * @param bodyOut         receives the encrypted content
     * @return the header that was written
     * @throws IOException if a stream fails
     */
    public static FileHeader encrypt(UUID userId, VaultKey vaultKey, int vaultKeyVersion, FileMetadata metadata,
                                     InputStream plain, OutputStream headerOut, OutputStream bodyOut) throws IOException {
        UUID fileId = UUID.randomUUID();
        byte[] dek = new byte[32];
        RANDOM.nextBytes(dek);
        byte[] vk = vaultKey.copyBytes();
        byte[] metaKey = null;
        try {
            metaKey = metaKey(dek);
            byte[] wrappedDek = new AesGcmJce(vk).encrypt(dek, dekAad(userId, fileId, vaultKeyVersion));
            byte[] encMeta = new AesGcmJce(metaKey).encrypt(metadata.encode(), metaAad(fileId));
            FileHeader header = new FileHeader(fileId, vaultKeyVersion, wrappedDek, encMeta);
            header.writeTo(headerOut);

            AesGcmHkdfStreaming streaming = streaming(dek);
            try (OutputStream encrypting = streaming.newEncryptingStream(new NonClosing(bodyOut), contentAad(header))) {
                copy(plain, encrypting);
            }
            bodyOut.flush();
            return header;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Encrypting the file failed.", e);
        } finally {
            Arrays.fill(dek, (byte) 0);
            Arrays.fill(vk, (byte) 0);
            if (metaKey != null) {
                Arrays.fill(metaKey, (byte) 0);
            }
        }
    }

    /**
     * Encrypts a file into one stream, header first. This is the local {@code .etvg} format.
     * The stream is not closed.
     */
    public static FileHeader encrypt(UUID userId, VaultKey vaultKey, int vaultKeyVersion, FileMetadata metadata,
                                     InputStream plain, OutputStream container) throws IOException {
        return encrypt(userId, vaultKey, vaultKeyVersion, metadata, plain, container, container);
    }

    /**
     * Decrypts the metadata only (for a file list). Does not touch the content.
     *
     * @throws VaultException AUTHENTICATION_FAILED if the key is wrong or the header was changed
     */
    public static FileMetadata readMetadata(UUID userId, VaultKey vaultKey, FileHeader header) {
        byte[] dek = openDek(userId, vaultKey, header);
        byte[] metaKey = null;
        try {
            metaKey = metaKey(dek);
            return FileMetadata.decode(new AesGcmJce(metaKey).decrypt(header.encMetadata(), metaAad(header.fileId())));
        } catch (GeneralSecurityException e) {
            throw new VaultException(VaultException.Kind.AUTHENTICATION_FAILED, "The file's metadata did not verify.", e);
        } finally {
            Arrays.fill(dek, (byte) 0);
            if (metaKey != null) {
                Arrays.fill(metaKey, (byte) 0);
            }
        }
    }

    /**
     * Decrypts a body that belongs to a header.
     *
     * @param body the encrypted content, read to its end. Not closed.
     * @param plain receives the content. Not closed. See the class description about failures.
     * @return the file's metadata
     * @throws VaultException AUTHENTICATION_FAILED for a wrong key, a changed header, or a changed, truncated
     *                        or reordered body
     * @throws IOException    if the body source or the output fails
     */
    public static FileMetadata decrypt(UUID userId, VaultKey vaultKey, FileHeader header, InputStream body,
                                       OutputStream plain) throws IOException {
        FileMetadata metadata = readMetadata(userId, vaultKey, header);
        byte[] dek = openDek(userId, vaultKey, header);
        try {
            AesGcmHkdfStreaming streaming = streaming(dek);
            SourceTracker source = new SourceTracker(body);
            try (InputStream decrypting = streaming.newDecryptingStream(source, contentAad(header))) {
                copy(decrypting, plain);
            } catch (IOException e) {
                if (source.failure != null) {
                    throw source.failure;
                }
                throw new VaultException(VaultException.Kind.AUTHENTICATION_FAILED,
                        "The file content did not verify. It was changed, cut short or is not this file's content.", e);
            }
            return metadata;
        } catch (GeneralSecurityException e) {
            throw new VaultException(VaultException.Kind.AUTHENTICATION_FAILED, "The file content did not verify.", e);
        } finally {
            Arrays.fill(dek, (byte) 0);
        }
    }

    /**
     * The content was longer than the limit given to {@link #decryptToBytes}.
     */
    public static final class TooLargeException extends IOException {
        private static final long serialVersionUID = 1L;

        TooLargeException(long limit) {
            super("The file is larger than " + limit + " bytes.");
        }
    }

    /**
     * Decrypts a file into memory, with a limit, for a viewer or an editor. Nothing is written to disk, and nothing
     * is returned unless every part verified (unlike writing to a stream, a failure here yields no plaintext at all).
     *
     * @param body     the encrypted content. Not closed.
     * @param maxBytes the most plaintext to accept
     * @return the content
     * @throws TooLargeException if the content is longer than {@code maxBytes} (checked while reading, so a file
     *                           whose stored size is wrong cannot use more memory than the limit)
     * @throws VaultException    see {@link #decrypt(UUID, VaultKey, FileHeader, InputStream, OutputStream)}
     */
    public static byte[] decryptToBytes(UUID userId, VaultKey vaultKey, FileHeader header, InputStream body, long maxBytes)
            throws IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream() {
            @Override
            public synchronized void write(byte[] b, int off, int len) {
                if (count + (long) len > maxBytes) {
                    throw new TooLargeUncheckedException();
                }
                super.write(b, off, len);
            }

            @Override
            public synchronized void write(int b) {
                if (count + 1L > maxBytes) {
                    throw new TooLargeUncheckedException();
                }
                super.write(b);
            }
        };
        try {
            decrypt(userId, vaultKey, header, body, out);
            return out.toByteArray();
        } catch (TooLargeUncheckedException e) {
            throw new TooLargeException(maxBytes);
        } finally {
            // The buffer's own array cannot be wiped through the public API; replace its content as far as possible.
            out.reset();
        }
    }

    private static final class TooLargeUncheckedException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        TooLargeUncheckedException() {
            super("too large", null, false, false);
        }
    }

    /**
     * Decrypts a local {@code .etvg} container (header, then body).
     *
     * @return the file's metadata
     */
    public static FileMetadata decrypt(UUID userId, VaultKey vaultKey, InputStream container, OutputStream plain)
            throws IOException {
        FileHeader header = FileHeader.readFrom(container);
        return decrypt(userId, vaultKey, header, container, plain);
    }

    /**
     * Decrypts a local {@code .etvg} container to a file, and the file appears at {@code target} only if
     * everything verified. On any failure nothing is left at {@code target} (an existing file there is
     * kept) and the scratch file is wiped and deleted.
     *
     * <p>The scratch file holds plaintext, so choose where it lives: pass a directory on the primary
     * drive, not on the data drive. When the scratch directory and the target are on different file
     * systems the verified file is copied beside the target first and then renamed, so the target
     * itself is replaced by one atomic rename and never holds a partial file.</p>
     *
     * <p>Wiping is best effort: overwriting a file does not reliably erase it on SSDs, journaling or
     * copy-on-write file systems.</p>
     *
     * @param container the {@code .etvg} bytes (header, then body). Not closed.
     * @param target    where the verified plaintext is put
     * @param scratchDir directory for the temporary plaintext, or null for the system temp directory
     * @return the file's metadata
     * @throws VaultException see {@link #decrypt(UUID, VaultKey, FileHeader, InputStream, OutputStream)}
     * @throws IOException    if a stream or a file operation fails
     */
    public static FileMetadata decryptToFile(UUID userId, VaultKey vaultKey, InputStream container, Path target,
                                             Path scratchDir) throws IOException {
        FileHeader header = FileHeader.readFrom(container);
        return decryptToFile(userId, vaultKey, header, container, target, scratchDir);
    }

    /**
     * Same as {@link #decryptToFile(UUID, VaultKey, InputStream, Path, Path)} for a header and a body
     * that are stored apart.
     */
    public static FileMetadata decryptToFile(UUID userId, VaultKey vaultKey, FileHeader header, InputStream body,
                                             Path target, Path scratchDir) throws IOException {
        Path scratch = Files.createTempFile(scratchDir != null ? scratchDir : Path.of(System.getProperty("java.io.tmpdir")),
                "etvg-", ".tmp");
        Path partial = null;
        try {
            FileMetadata metadata;
            try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(scratch))) {
                metadata = decrypt(userId, vaultKey, header, body, out);
            }
            // Everything verified. Only now does anything come near the target.
            try {
                Files.move(scratch, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException | java.nio.file.FileAlreadyExistsException sameDriveOrExists) {
                Path directory = target.toAbsolutePath().getParent();
                partial = Files.createTempFile(directory, ".etvg-", ".part");
                Files.copy(scratch, partial, StandardCopyOption.REPLACE_EXISTING);
                try {
                    Files.move(partial, target, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException | java.nio.file.FileAlreadyExistsException e) {
                    Files.move(partial, target, StandardCopyOption.REPLACE_EXISTING);
                }
                partial = null;
            }
            return metadata;
        } finally {
            wipeAndDelete(scratch);
            if (partial != null) {
                Files.deleteIfExists(partial);
            }
        }
    }

    private static void wipeAndDelete(Path file) {
        try {
            if (Files.exists(file)) {
                try (RandomAccessFile raf = new RandomAccessFile(file.toFile(), "rw")) {
                    long left = raf.length();
                    byte[] zeros = new byte[64 * 1024];
                    raf.seek(0);
                    while (left > 0) {
                        int n = (int) Math.min(zeros.length, left);
                        raf.write(zeros, 0, n);
                        left -= n;
                    }
                    raf.getFD().sync();
                }
            }
        } catch (IOException ignored) {
            // Best effort. The file is deleted below either way.
        } finally {
            try {
                Files.deleteIfExists(file);
            } catch (IOException ignored) {
                // Nothing more can be done here.
            }
        }
    }

    /**
     * Wraps a file's data key under a different vault key generation without touching the body. Used when the
     * vault key is rotated.
     *
     * @return a header for the same file under the new key
     */
    public static FileHeader rewrapDek(UUID userId, VaultKey oldKey, VaultKey newKey, int newVaultKeyVersion,
                                       FileHeader header) {
        byte[] dek = openDek(userId, oldKey, header);
        byte[] nk = newKey.copyBytes();
        try {
            byte[] wrapped = new AesGcmJce(nk).encrypt(dek, dekAad(userId, header.fileId(), newVaultKeyVersion));
            return new FileHeader(header.fileId(), newVaultKeyVersion, wrapped, header.encMetadata());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Re-wrapping the data key failed.", e);
        } finally {
            Arrays.fill(dek, (byte) 0);
            Arrays.fill(nk, (byte) 0);
        }
    }

    private static byte[] openDek(UUID userId, VaultKey vaultKey, FileHeader header) {
        byte[] vk = vaultKey.copyBytes();
        try {
            return new AesGcmJce(vk).decrypt(header.wrappedDek(), dekAad(userId, header.fileId(), header.vaultKeyVersion()));
        } catch (GeneralSecurityException e) {
            throw new VaultException(VaultException.Kind.AUTHENTICATION_FAILED,
                    "The file's key could not be opened. The vault key is wrong or the file header was changed.", e);
        } finally {
            Arrays.fill(vk, (byte) 0);
        }
    }

    private static byte[] metaKey(byte[] dek) throws GeneralSecurityException {
        return Hkdf.computeHkdf("HmacSha256", dek, NO_SALT, META_INFO, 32);
    }

    private static AesGcmHkdfStreaming streaming(byte[] dek) throws GeneralSecurityException {
        return new AesGcmHkdfStreaming(dek, "HmacSha256", 32, SEGMENT_BYTES, 0);
    }

    static byte[] dekAad(UUID userId, UUID fileId, int vaultKeyVersion) {
        return Aad.build("etvg-dek-v1", Aad.uuid(userId), Aad.uuid(fileId), Aad.integer(vaultKeyVersion));
    }

    static byte[] metaAad(UUID fileId) {
        return Aad.build("etvg-meta-v1", Aad.uuid(fileId));
    }

    static byte[] contentAad(FileHeader header) {
        return Aad.build("etvg-content-v1", Aad.uuid(header.fileId()), Aad.integer(FileHeader.FORMAT_VERSION));
    }

    private static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] buffer = new byte[64 * 1024];
        try {
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
        } finally {
            Arrays.fill(buffer, (byte) 0);
        }
    }

    /** Lets Tink finish its last segment without closing the caller's stream. */
    private static final class NonClosing extends FilterOutputStream {
        NonClosing(OutputStream out) {
            super(out);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            out.write(b, off, len);
        }

        @Override
        public void close() throws IOException {
            flush();
        }
    }

    /**
     * Remembers a failure of the underlying source, so a broken connection is reported as an I/O
     * problem and not mistaken for tampering.
     */
    private static final class SourceTracker extends FilterInputStream {
        IOException failure;

        SourceTracker(InputStream in) {
            super(in);
        }

        @Override
        public int read() throws IOException {
            try {
                return super.read();
            } catch (IOException e) {
                failure = e;
                throw e;
            }
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            try {
                return super.read(b, off, len);
            } catch (IOException e) {
                failure = e;
                throw e;
            }
        }

        @Override
        public void close() {
            // The caller owns the source.
        }
    }
}
