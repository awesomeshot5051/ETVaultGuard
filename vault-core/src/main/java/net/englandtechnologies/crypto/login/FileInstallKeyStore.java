package net.englandtechnologies.crypto.login;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Keeps the install key in one file.
 *
 * <p><b>What this protects, and what it does not.</b> The key file holds the 32 byte seed of the install key in plain
 * form. Anyone who can read the file can use the key: a stolen key file is a stolen install binding. This store
 * therefore protects a stolen session token (from logs, a proxy, server memory, the network), because the token is useless
 * without the key. It does not protect against malware running as the user, a backup or disk copy of the user's files, or
 * another person logged in as the same user. Protection by a keyring, a device secret or the operating system's key store
 * comes later (a different {@link InstallKeyStore}); nothing here claims it.</p>
 *
 * <p><b>File format.</b> 8 bytes of magic {@code ETVGIK1\n}, then the 32 byte seed. 40 bytes in all. Anything else is
 * treated as damaged.</p>
 *
 * <p><b>Permissions.</b> On systems with POSIX permissions the file is created with mode 0600 and its folder is made 0700
 * if this class creates it. The file is created with the restrictive mode from the start, before the seed is written, then
 * moved into place, so there is no moment when the seed is readable by others. On load, a file that group or others can
 * read is tightened to 0600; if that fails the file is reported as damaged and not used. On Windows the file's access
 * control list is replaced by a single entry that grants only the owner access, and inheritance is removed (the new
 * file's list is replaced before the seed is written). If the file system supports neither POSIX permissions nor ACLs,
 * the store refuses to write (fails closed): the caller then runs without a key and tells the user. The Windows path is
 * written from the API documentation and has not been run on Windows.</p>
 *
 * <p>The key is never logged, and the seed does not appear in any message or {@code toString}.</p>
 */
public final class FileInstallKeyStore implements InstallKeyStore {

    public static final String FILE_NAME = "install-key.bin";
    private static final byte[] MAGIC = "ETVGIK1\n".getBytes(StandardCharsets.US_ASCII);
    private static final int FILE_BYTES = 8 + SignKeyDerivation.SEED_BYTES;
    private static final Set<PosixFilePermission> OWNER_ONLY_FILE = PosixFilePermissions.fromString("rw-------");
    private static final Set<PosixFilePermission> OWNER_ONLY_DIR = PosixFilePermissions.fromString("rwx------");

    private final Path file;
    private final SecureRandom random;

    /**
     * @param directory the folder that holds the key file (created if absent)
     */
    public FileInstallKeyStore(Path directory) {
        this(directory, new SecureRandom());
    }

    FileInstallKeyStore(Path directory, SecureRandom random) {
        this.file = directory.toAbsolutePath().normalize().resolve(FILE_NAME);
        this.random = random;
    }

    public Path file() {
        return file;
    }

    @Override
    public Optional<SigningKey> load() throws InstallKeyException {
        Optional<byte[]> seed = loadSeed();
        if (seed.isEmpty()) {
            return Optional.empty();
        }
        try {
            return Optional.of(SigningKey.fromSeed(seed.get()));
        } finally {
            Arrays.fill(seed.get(), (byte) 0);
        }
    }

    /**
     * The 32 byte seed in the file, for moving it to another store. The caller wipes it.
     *
     * @return the seed, or empty if there is no file
     * @throws InstallKeyException if the file exists but is damaged
     */
    public Optional<byte[]> loadSeed() throws InstallKeyException {
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            throw new InstallKeyException("The install key path is not a regular file.", true, null);
        }
        byte[] content;
        try {
            tightenIfNeeded();
            content = Files.readAllBytes(file);
        } catch (IOException | UnsupportedOperationException e) {
            throw new InstallKeyException("The install key file could not be read safely.", true, null);
        }
        try {
            if (content.length != FILE_BYTES || !Arrays.equals(Arrays.copyOf(content, MAGIC.length), MAGIC)) {
                throw new InstallKeyException("The install key file is damaged.", true, null);
            }
            return Optional.of(Arrays.copyOfRange(content, MAGIC.length, FILE_BYTES));
        } finally {
            Arrays.fill(content, (byte) 0);
        }
    }

    /**
     * Overwrites the file with zeros and removes it, once its key lives somewhere else. Best effort on the overwrite (a journaling or
     * flash file system may keep old blocks); the removal is what matters.
     *
     * @return true if the file is gone
     */
    public boolean deleteFile() {
        try {
            if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    Files.write(file, new byte[FILE_BYTES]);
                } catch (IOException ignored) {
                    // Removing it is still worth doing.
                }
            }
            return Files.deleteIfExists(file) || !Files.exists(file, LinkOption.NOFOLLOW_LINKS);
        } catch (IOException e) {
            return false;
        }
    }

    @Override
    public SigningKey create() throws InstallKeyException {
        if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            throw new InstallKeyException("An install key already exists.", false, null);
        }
        return write(false);
    }

    @Override
    public SigningKey replaceDamaged() throws InstallKeyException {
        return write(true);
    }

    /** Returns the stored key, or creates one if there is none. A damaged file is an error, never silently replaced. */
    public SigningKey loadOrCreate() throws InstallKeyException {
        Optional<SigningKey> existing = load();
        return existing.isPresent() ? existing.get() : create();
    }

    private SigningKey write(boolean replace) throws InstallKeyException {
        byte[] seed = new byte[SignKeyDerivation.SEED_BYTES];
        random.nextBytes(seed);
        byte[] content = new byte[FILE_BYTES];
        System.arraycopy(MAGIC, 0, content, 0, MAGIC.length);
        System.arraycopy(seed, 0, content, MAGIC.length, seed.length);
        Path temp = null;
        try {
            Path directory = file.getParent();
            createDirectory(directory);
            temp = createRestrictedTemp(directory);
            Files.write(temp, content);
            if (replace) {
                moveReplacing(temp, file);
            } else {
                try {
                    Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(temp, file);
                } catch (FileAlreadyExistsException e) {
                    throw new InstallKeyException("An install key already exists.", false, null);
                }
            }
            temp = null;
            return SigningKey.fromSeed(seed);
        } catch (IOException | UnsupportedOperationException e) {
            throw new InstallKeyException("The install key could not be stored safely.", false, null);
        } finally {
            Arrays.fill(seed, (byte) 0);
            Arrays.fill(content, (byte) 0);
            if (temp != null) {
                try {
                    Files.deleteIfExists(temp);
                } catch (IOException ignored) {
                    // Nothing more can be done; the temporary file never held the seed readable by others.
                }
            }
        }
    }

    private static void moveReplacing(Path from, Path to) throws IOException {
        try {
            Files.move(from, to, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(from, to, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void createDirectory(Path directory) throws IOException {
        if (Files.isDirectory(directory)) {
            return;
        }
        if (posix(directory.getParent() == null ? directory : directory.getParent())) {
            Files.createDirectories(directory, PosixFilePermissions.asFileAttribute(OWNER_ONLY_DIR));
        } else {
            Files.createDirectories(directory);
        }
    }

    /** Creates an empty file that only the owner can use, so the seed is never written to a file others could open. */
    private Path createRestrictedTemp(Path directory) throws IOException {
        Path temp = directory.resolve(FILE_NAME + "." + Long.toHexString(random.nextLong()) + ".tmp");
        if (posix(directory)) {
            return Files.createFile(temp, PosixFilePermissions.asFileAttribute(OWNER_ONLY_FILE));
        }
        AclFileAttributeView acl = Files.getFileAttributeView(directory, AclFileAttributeView.class);
        if (acl == null) {
            throw new UnsupportedOperationException("no way to restrict the file");
        }
        Files.createFile(temp);
        restrictAcl(temp);
        return temp;
    }

    private static void restrictAcl(Path path) throws IOException {
        AclFileAttributeView view = Files.getFileAttributeView(path, AclFileAttributeView.class);
        if (view == null) {
            throw new UnsupportedOperationException("no ACL support");
        }
        UserPrincipal owner = view.getOwner();
        AclEntry entry = AclEntry.newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(owner)
                .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                .build();
        view.setAcl(List.of(entry));
        List<AclEntry> now = view.getAcl();
        if (now.size() != 1 || !now.get(0).principal().equals(owner)) {
            throw new IOException("the ACL could not be restricted");
        }
    }

    private void tightenIfNeeded() throws IOException {
        if (!posix(file)) {
            return;
        }
        PosixFileAttributeView view = Files.getFileAttributeView(file, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        Set<PosixFilePermission> current = view.readAttributes().permissions();
        if (!current.equals(OWNER_ONLY_FILE)) {
            view.setPermissions(OWNER_ONLY_FILE);
            if (!view.readAttributes().permissions().equals(OWNER_ONLY_FILE)) {
                throw new IOException("permissions could not be tightened");
            }
        }
    }

    private static boolean posix(Path path) {
        return path.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    @Override
    public String toString() {
        return "FileInstallKeyStore[" + file.getFileName() + "]";
    }
}
