package net.englandtechnologies.vaultApp.vault;

import net.englandtechnologies.crypto.vault.FileCrypto;
import net.englandtechnologies.crypto.vault.FileHeader;
import net.englandtechnologies.crypto.vault.FileMetadata;
import net.englandtechnologies.crypto.vault.VaultEntry;
import net.englandtechnologies.crypto.vault.VaultException;
import net.englandtechnologies.crypto.vault.VaultIndex;
import net.englandtechnologies.crypto.vault.VaultKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

/**
 * The vault as a file explorer: folders, names, rename, move, copy, trash, search, and adding and decrypting
 * several files and whole folders at once. Everything the person sees (names, folders, sizes, dates) lives in one
 * encrypted index ({@link VaultIndex}); on disk there are only containers with random names.
 *
 * <pre>
 * &lt;vault folder&gt;/index.etvi            the encrypted tree (and index.etvi.bak, the generation before)
 * &lt;vault folder&gt;/data/ab/&lt;uuid&gt;.etvg  one container per file, sharded by the first two characters of its id
 * &lt;vault folder&gt;/vault.lock           held while the vault is open, so only one window writes
 * </pre>
 *
 * <p><b>Order of writes</b> (so a crash or a full disk never loses a file): adding writes the container, then the
 * index. Editing writes a new container, then points the entry at it, then deletes the old one. Deleting forever
 * saves the index, then deletes the container. Moving and renaming are one index write. The index is written to a
 * temporary file, the previous one is copied to {@code .bak}, and the new one is renamed into place, so there is
 * always a complete index. A container the index does not know (after a crash) is adopted into a top-level folder
 * named {@code Recovered} the next time the vault opens, and an entry whose container is gone is reported by
 * {@link #missing()}.</p>
 *
 * <p>The store holds no key of its own: the caller owns the {@link VaultKey} and must keep it open while the store
 * is in use. It is safe to call from several threads. Methods that read or write files must not run on the UI
 * thread.</p>
 */
public final class VaultStore implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(VaultStore.class);

    public static final String INDEX_FILE = "index.etvi";
    public static final String RECOVERED = "Recovered";
    /** The file name ending of a container. */
    public static final String EXTENSION = ".etvg";
    static final int MAX_NAME_BYTES = 255;
    public static final int MAX_DEPTH = 64;
    private static final int SAVE_EVERY = 25;
    private static final int MAX_PROBLEMS = 50;

    // ------------------------------------------------------------------ results and progress

    /**
     * How far a long operation has got, for a progress bar.
     *
     * @param filesDone  files finished
     * @param filesTotal files in the whole operation (known before it starts)
     * @param bytesDone  plaintext bytes processed
     * @param bytesTotal plaintext bytes in the whole operation
     * @param current    name of the file being worked on
     */
    public record Progress(long filesDone, long filesTotal, long bytesDone, long bytesTotal, String current) {
    }

    /** Receives {@link Progress} on the thread doing the work. Keep it quick. */
    public interface Listener {
        void progress(Progress progress);
    }

    /**
     * @param skipped links and other things that are not regular files, which are never followed
     */
    public record AddResult(int filesAdded, int foldersCreated, int skipped, List<String> problems, boolean canceled) {
    }

    public record DecryptResult(int filesDecrypted, int foldersCreated, List<String> problems, boolean canceled) {
    }

    public record CopyResult(List<VaultEntry> created, List<String> problems, boolean canceled) {
    }

    /**
     * What to do when a file being decrypted has the name of one already in the target folder.
     */
    public enum ConflictMode {
        /** Keep both: the new file gets " (1)", " (2)" and so on in its name. Nothing existing is touched. */
        KEEP_BOTH,
        /** The new file replaces the existing one (a file at a time, atomically, and only after it fully verified). */
        OVERWRITE
    }

    /** What happens at each step, for tests to make a step fail. */
    interface Faults {
        void at(String step) throws IOException;
    }

    private record Change(VaultEntry before, VaultEntry after) {
    }

    // ------------------------------------------------------------------ state

    private final UUID userId;
    private final VaultKey key;
    private final int keyVersion;
    private final Path vaultDir;
    private final Path dataDir;
    private final Object lock = new Object();
    private final Map<UUID, VaultEntry> byId = new LinkedHashMap<>();
    private final Map<UUID, Set<UUID>> childrenOf = new HashMap<>();
    private final Map<UUID, Map<String, UUID>> names = new HashMap<>();
    private final Set<UUID> missing = new HashSet<>();
    private final List<Change> unsaved = new ArrayList<>();
    private long revision;
    private boolean usedBackup;
    private FileChannel lockChannel;
    private FileLock fileLock;
    private Faults faults = step -> {
    };
    private volatile boolean closed;

    private VaultStore(UUID userId, VaultKey key, int keyVersion, Path vaultDir) {
        this.userId = userId;
        this.key = key;
        this.keyVersion = keyVersion;
        this.vaultDir = vaultDir;
        this.dataDir = vaultDir.resolve("data");
    }

    void setFaults(Faults faults) {
        this.faults = faults;
    }

    // ------------------------------------------------------------------ opening

    /**
     * Opens the vault in a folder: takes the lock, reads the index (the backup copy if the index is damaged), and
     * adopts any container the index does not know.
     *
     * @param vaultFolder the folder that holds {@code index.etvi} and {@code data/} (created if missing)
     * @throws StoreException LOCKED if it is open elsewhere, INDEX_DAMAGED if neither index copy can be read
     * @throws VaultException AUTHENTICATION_FAILED if the key does not open the index (wrong account or key)
     */
    public static VaultStore open(UUID userId, VaultKey key, int keyVersion, Path vaultFolder) throws IOException {
        return open(userId, key, keyVersion, vaultFolder, false);
    }

    /**
     * Like {@link #open(UUID, VaultKey, int, Path)}, but when the index cannot be read it starts over: every container
     * it can open goes into {@code Recovered}, under the folder and name it was added with. Names changed since then
     * are lost. Use it only after {@link StoreException.Kind#INDEX_DAMAGED}.
     */
    public static VaultStore openRebuilding(UUID userId, VaultKey key, int keyVersion, Path vaultFolder) throws IOException {
        return open(userId, key, keyVersion, vaultFolder, true);
    }

    private static VaultStore open(UUID userId, VaultKey key, int keyVersion, Path vaultFolder, boolean rebuild) throws IOException {
        VaultStore store = new VaultStore(userId, key, keyVersion, vaultFolder.toAbsolutePath().normalize());
        try {
            store.start(rebuild);
            return store;
        } catch (IOException | RuntimeException e) {
            store.close();
            throw e;
        }
    }

    private void start(boolean rebuild) throws IOException {
        Files.createDirectories(dataDir);
        acquireLock();
        removeLeftovers();
        sweepLooseContainers();
        boolean repaired = loadIndex(rebuild);
        boolean adopted = reconcile();
        if (repaired || adopted) {
            saveIndexNow();
        }
    }

    private void acquireLock() throws IOException {
        lockChannel = FileChannel.open(vaultDir.resolve("vault.lock"), StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        try {
            fileLock = lockChannel.tryLock();
        } catch (OverlappingFileLockException e) {
            fileLock = null;
        }
        if (fileLock == null) {
            lockChannel.close();
            lockChannel = null;
            throw new StoreException(StoreException.Kind.LOCKED, "The vault is open in another window or program.");
        }
    }

    /** Temporary files from an interrupted write are incomplete by definition, and nobody else holds the lock. */
    private void removeLeftovers() throws IOException {
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dataDir, ".etvg-*.part")) {
            for (Path p : stream) {
                Files.deleteIfExists(p);
            }
        }
        Files.deleteIfExists(vaultDir.resolve(INDEX_FILE + ".tmp"));
    }

    /** Containers lying directly in the vault folder (the 12.0 layout) move into the sharded data folder. */
    private void sweepLooseContainers() throws IOException {
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(vaultDir, "*" + EXTENSION)) {
            for (Path p : stream) {
                String name = p.getFileName().toString();
                UUID id = parseContainerName(name);
                if (id != null && Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                    Path target = containerPath(id);
                    if (!Files.exists(target)) {
                        Files.createDirectories(target.getParent());
                        Files.move(p, target);
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ index file

    private Path indexPath() {
        return vaultDir.resolve(INDEX_FILE);
    }

    /** @return true if something was repaired and the index should be written */
    private boolean loadIndex(boolean rebuild) throws IOException {
        Path index = indexPath();
        Path backup = vaultDir.resolve(INDEX_FILE + ".bak");
        VaultIndex.Loaded loaded = null;
        VaultException firstFailure = null;
        if (Files.exists(index)) {
            try {
                loaded = readIndex(index);
            } catch (VaultException e) {
                firstFailure = e;
            }
        }
        if (loaded == null && Files.exists(backup)) {
            try {
                loaded = readIndex(backup);
                usedBackup = true;
                log.warn("The vault index could not be read; the previous copy was used.");
            } catch (VaultException e) {
                if (firstFailure == null) {
                    firstFailure = e;
                }
            }
        }
        if (loaded == null && firstFailure != null && !rebuild) {
            // The key was proven by unlocking, so an index that does not open is damaged or was changed. (A different
            // account's index looks the same, and is reported the same way: nothing is changed either way.)
            throw new StoreException(StoreException.Kind.INDEX_DAMAGED,
                    "The vault's folder index cannot be read. The files are still there and can be recovered.", firstFailure);
        }
        if (loaded == null) {
            revision = 0;
            if (rebuild) {
                keepDamagedCopies();
            }
            return false;
        }
        revision = loaded.revision();
        return install(loaded.entries());
    }

    /**
     * Before starting over, set the unreadable index files aside instead of letting the next save overwrite them. If
     * the key was merely the wrong one, nothing is lost and the right key still opens them.
     */
    private void keepDamagedCopies() throws IOException {
        String stamp = String.valueOf(System.currentTimeMillis());
        for (String name : new String[]{INDEX_FILE, INDEX_FILE + ".bak"}) {
            Path file = vaultDir.resolve(name);
            if (Files.exists(file)) {
                Files.move(file, vaultDir.resolve(name + ".damaged-" + stamp));
            }
        }
    }

    private VaultIndex.Loaded readIndex(Path file) throws IOException {
        long size = Files.size(file);
        if (size > VaultIndex.MAX_FILE_BYTES) {
            throw new VaultException(VaultException.Kind.MALFORMED, "The vault index is too large.");
        }
        return VaultIndex.open(userId, key, keyVersion, Files.readAllBytes(file));
    }

    /**
     * Fills the in-memory tree from a loaded index and repairs what cannot be right: names that are not allowed,
     * parents that do not exist or loop, and two items with the same name in a folder.
     *
     * @return true if anything was repaired
     */
    private boolean install(List<VaultEntry> loaded) {
        boolean repaired = false;
        Map<UUID, VaultEntry> raw = new LinkedHashMap<>();
        for (VaultEntry e : loaded) {
            raw.put(e.id(), e);
        }
        // Parents that are missing, are not folders, or lead into a loop go to the top level.
        Map<UUID, VaultEntry> fixed = new LinkedHashMap<>();
        for (VaultEntry e : raw.values()) {
            VaultEntry current = e;
            if (!current.parentId().equals(VaultEntry.ROOT) && !hasSoundAncestry(raw, current)) {
                current = current.withParent(VaultEntry.ROOT);
                repaired = true;
            }
            fixed.put(current.id(), current);
        }
        for (VaultEntry e : fixed.values()) {
            VaultEntry current = e;
            String name = current.name();
            if (!isValidName(name)) {
                current = current.withName(PathNames.cleanName(name.replace('/', '_').replace('\\', '_')));
                repaired = true;
            }
            // Same name twice in one folder (not counting the trash): the later one is renamed.
            if (!current.isTrashed()) {
                String wanted = current.name();
                String unique = uniqueNameIn(current.parentId(), wanted);
                if (!unique.equals(wanted)) {
                    current = current.withName(unique);
                    repaired = true;
                }
            }
            put(current);
        }
        return repaired;
    }

    private static boolean hasSoundAncestry(Map<UUID, VaultEntry> raw, VaultEntry start) {
        Set<UUID> seen = new HashSet<>();
        VaultEntry current = start;
        for (int depth = 0; depth <= MAX_DEPTH; depth++) {
            if (current.parentId().equals(VaultEntry.ROOT)) {
                return true;
            }
            if (!seen.add(current.id())) {
                return false;
            }
            VaultEntry parent = raw.get(current.parentId());
            if (parent == null || !parent.isFolder()) {
                return false;
            }
            current = parent;
        }
        return false;
    }

    /** Writes the index: temp file, previous copy to .bak, rename. There is always a complete index on disk. */
    private void saveIndexNow() throws IOException {
        List<VaultEntry> all = new ArrayList<>(byId.values());
        long next = revision + 1;
        byte[] bytes = VaultIndex.seal(userId, key, keyVersion, next, all);
        Path tmp = vaultDir.resolve(INDEX_FILE + ".tmp");
        try (FileChannel out = FileChannel.open(tmp, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING)) {
            out.write(java.nio.ByteBuffer.wrap(bytes));
            out.force(true);
        }
        Path index = indexPath();
        if (Files.exists(index)) {
            Files.copy(index, vaultDir.resolve(INDEX_FILE + ".bak"), StandardCopyOption.REPLACE_EXISTING);
        }
        try {
            Files.move(tmp, index, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(tmp, index, StandardCopyOption.REPLACE_EXISTING);
        }
        revision = next;
        unsaved.clear();
        faults.at("index-saved");
    }

    // ------------------------------------------------------------------ the in-memory tree

    private void put(VaultEntry entry) {
        VaultEntry old = byId.get(entry.id());
        if (old != null) {
            unindex(old);
        }
        byId.put(entry.id(), entry);
        childrenOf.computeIfAbsent(entry.parentId(), k -> new LinkedHashSet<>()).add(entry.id());
        if (!entry.isTrashed()) {
            names.computeIfAbsent(entry.parentId(), k -> new HashMap<>()).put(nameKey(entry.name()), entry.id());
        }
    }

    private void remove(UUID id) {
        VaultEntry old = byId.remove(id);
        if (old != null) {
            unindex(old);
        }
    }

    private void unindex(VaultEntry old) {
        Set<UUID> siblings = childrenOf.get(old.parentId());
        if (siblings != null) {
            siblings.remove(old.id());
        }
        Map<String, UUID> taken = names.get(old.parentId());
        if (taken != null && old.id().equals(taken.get(nameKey(old.name())))) {
            taken.remove(nameKey(old.name()));
        }
    }

    private static String nameKey(String name) {
        return name.toLowerCase(Locale.ROOT);
    }

    private boolean nameTaken(UUID parent, String name, UUID except) {
        Map<String, UUID> taken = names.get(parent);
        UUID holder = taken == null ? null : taken.get(nameKey(name));
        return holder != null && !holder.equals(except);
    }

    private String uniqueNameIn(UUID parent, String wanted) {
        return uniqueNameIn(parent, wanted, null);
    }

    private String uniqueNameIn(UUID parent, String wanted, UUID except) {
        if (!nameTaken(parent, wanted, except)) {
            return wanted;
        }
        String[] parts = PathNames.split(wanted);
        for (int i = 1; i < 100_000; i++) {
            String candidate = parts[0] + " (" + i + ")" + parts[1];
            if (!nameTaken(parent, candidate, except)) {
                return candidate;
            }
        }
        throw new StoreException(StoreException.Kind.NAME_TAKEN, "Too many items with the same name.");
    }

    private void apply(List<Change> changes) {
        for (Change c : changes) {
            if (c.after() == null) {
                remove(c.before().id());
            } else {
                put(c.after());
            }
        }
    }

    private void rollback(List<Change> changes) {
        for (int i = changes.size() - 1; i >= 0; i--) {
            Change c = changes.get(i);
            if (c.before() == null) {
                remove(c.after().id());
            } else {
                put(c.before());
            }
        }
    }

    /** Applies the changes and saves the index. If the save fails, the in-memory tree goes back to what it was. */
    private void commit(List<Change> changes) throws IOException {
        apply(changes);
        try {
            saveIndexNow();
        } catch (IOException | RuntimeException e) {
            rollback(changes);
            throw e;
        }
    }

    // ------------------------------------------------------------------ names

    /**
     * @return true if the name is allowed in the vault: 1 to 255 bytes, no slash, backslash or control character,
     * and not "." or ".."
     */
    public static boolean isValidName(String name) {
        if (name == null || name.isBlank() || name.equals(".") || name.equals("..")) {
            return false;
        }
        if (name.getBytes(StandardCharsets.UTF_8).length > MAX_NAME_BYTES) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c == '/' || c == '\\' || c < 0x20 || c == 0x7f) {
                return false;
            }
        }
        return true;
    }

    private static void requireValid(String name) {
        if (!isValidName(name)) {
            throw new StoreException(StoreException.Kind.INVALID_NAME,
                    "A name must be 1 to 255 characters, with no slash, backslash or control character, and not \".\" or \"..\".");
        }
    }

    /** A real file name made into one the vault accepts, for adding from the file system. */
    static String nameFromFileSystem(String osName) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < osName.length(); i++) {
            char c = osName.charAt(i);
            b.append(c == '/' || c == '\\' || c < 0x20 || c == 0x7f ? '_' : c);
        }
        String name = b.toString();
        while (name.getBytes(StandardCharsets.UTF_8).length > MAX_NAME_BYTES && name.length() > 1) {
            name = name.substring(0, name.length() - 1);
        }
        return isValidName(name) ? name : "_";
    }

    // ------------------------------------------------------------------ reading the tree

    public long revision() {
        synchronized (lock) {
            return revision;
        }
    }

    /** @return true if the index could not be read and the previous copy was used */
    public boolean usedBackupIndex() {
        return usedBackup;
    }

    public int count() {
        synchronized (lock) {
            return byId.size();
        }
    }

    public Optional<VaultEntry> get(UUID id) {
        synchronized (lock) {
            return Optional.ofNullable(byId.get(id));
        }
    }

    /**
     * @return the items in a folder (use {@link VaultEntry#ROOT} for the top level), folders first and then by name,
     * without anything in the trash
     */
    public List<VaultEntry> children(UUID folder) {
        synchronized (lock) {
            List<VaultEntry> list = new ArrayList<>();
            for (UUID id : childrenOf.getOrDefault(folder, Set.of())) {
                VaultEntry e = byId.get(id);
                if (e != null && !e.isTrashed()) {
                    list.add(e);
                }
            }
            list.sort(BY_KIND_THEN_NAME);
            return list;
        }
    }

    /** @return the items that were deleted, most recent first. Items inside a trashed folder are not listed on their own. */
    public List<VaultEntry> trash() {
        synchronized (lock) {
            List<VaultEntry> list = new ArrayList<>();
            for (VaultEntry e : byId.values()) {
                if (e.isTrashed()) {
                    list.add(e);
                }
            }
            list.sort(Comparator.comparingLong(VaultEntry::trashedAtMillis).reversed());
            return list;
        }
    }

    /**
     * @return the folders from the top level down to the item, for a breadcrumb bar. Empty for the top level.
     */
    public List<VaultEntry> path(UUID id) {
        synchronized (lock) {
            Deque<VaultEntry> path = new ArrayDeque<>();
            VaultEntry current = byId.get(id);
            for (int depth = 0; current != null && depth <= MAX_DEPTH; depth++) {
                path.addFirst(current);
                current = byId.get(current.parentId());
            }
            return new ArrayList<>(path);
        }
    }

    /**
     * Finds items by part of their name, ignoring case. Items in the trash are not found.
     *
     * @param inside a folder to search within (and below), or {@link VaultEntry#ROOT} for everywhere
     */
    public List<VaultEntry> search(String text, UUID inside) {
        String needle = text == null ? "" : text.trim().toLowerCase(Locale.ROOT);
        if (needle.isEmpty()) {
            return List.of();
        }
        synchronized (lock) {
            List<VaultEntry> found = new ArrayList<>();
            for (VaultEntry e : byId.values()) {
                if (e.name().toLowerCase(Locale.ROOT).contains(needle) && !isInTrash(e) && isWithin(e, inside)) {
                    found.add(e);
                }
            }
            found.sort(BY_KIND_THEN_NAME);
            return found;
        }
    }

    /** @return files whose container is gone (deleted or moved outside the program) */
    public Set<UUID> missing() {
        synchronized (lock) {
            Set<UUID> ids = new HashSet<>();
            for (VaultEntry e : byId.values()) {
                if (!e.isFolder() && missing.contains(e.contentId())) {
                    ids.add(e.id());
                }
            }
            return ids;
        }
    }

    private static final Comparator<VaultEntry> BY_KIND_THEN_NAME = Comparator
            .comparing((VaultEntry e) -> !e.isFolder())
            .thenComparing(e -> e.name().toLowerCase(Locale.ROOT))
            .thenComparing(VaultEntry::name);

    private boolean isInTrash(VaultEntry entry) {
        VaultEntry current = entry;
        for (int depth = 0; current != null && depth <= MAX_DEPTH; depth++) {
            if (current.isTrashed()) {
                return true;
            }
            current = byId.get(current.parentId());
        }
        return false;
    }

    private boolean isWithin(VaultEntry entry, UUID folder) {
        if (folder == null || folder.equals(VaultEntry.ROOT)) {
            return true;
        }
        VaultEntry current = byId.get(entry.parentId());
        for (int depth = 0; current != null && depth <= MAX_DEPTH; depth++) {
            if (current.id().equals(folder)) {
                return true;
            }
            current = byId.get(current.parentId());
        }
        return false;
    }

    private int depthOf(UUID folder) {
        int depth = 0;
        UUID current = folder;
        while (!current.equals(VaultEntry.ROOT) && depth <= MAX_DEPTH + 1) {
            VaultEntry e = byId.get(current);
            if (e == null) {
                break;
            }
            depth++;
            current = e.parentId();
        }
        return depth;
    }

    private int heightOf(VaultEntry entry) {
        int height = 0;
        for (UUID child : childrenOf.getOrDefault(entry.id(), Set.of())) {
            VaultEntry c = byId.get(child);
            if (c != null) {
                height = Math.max(height, 1 + heightOf(c));
            }
        }
        return height;
    }

    private void requireFolder(UUID folder) {
        if (folder.equals(VaultEntry.ROOT)) {
            return;
        }
        VaultEntry e = byId.get(folder);
        if (e == null) {
            throw new StoreException(StoreException.Kind.NOT_FOUND, "That folder no longer exists.");
        }
        if (!e.isFolder()) {
            throw new StoreException(StoreException.Kind.NOT_A_FOLDER, "That is not a folder.");
        }
        if (isInTrash(e)) {
            throw new StoreException(StoreException.Kind.IN_TRASH, "That folder is in the trash.");
        }
    }

    private VaultEntry require(UUID id) {
        VaultEntry e = byId.get(id);
        if (e == null) {
            throw new StoreException(StoreException.Kind.NOT_FOUND, "That item no longer exists.");
        }
        return e;
    }

    private VaultEntry requireFile(UUID id) {
        VaultEntry e = require(id);
        if (e.isFolder()) {
            throw new StoreException(StoreException.Kind.NOT_FOUND, "That is a folder, not a file.");
        }
        return e;
    }

    // ------------------------------------------------------------------ folders, rename, move, trash

    /**
     * Creates a folder.
     *
     * @throws StoreException INVALID_NAME, NAME_TAKEN, NOT_FOUND, NOT_A_FOLDER or IN_TRASH
     */
    public VaultEntry createFolder(UUID parent, String name) throws IOException {
        requireValid(name);
        synchronized (lock) {
            requireFolder(parent);
            if (nameTaken(parent, name, null)) {
                throw new StoreException(StoreException.Kind.NAME_TAKEN, "\"" + name + "\" already exists in this folder.");
            }
            checkRoom(1);
            if (depthOf(parent) + 1 > MAX_DEPTH) {
                throw new StoreException(StoreException.Kind.TOO_MANY, "Folders are nested too deeply.");
            }
            VaultEntry folder = VaultEntry.folder(UUID.randomUUID(), parent, name, System.currentTimeMillis());
            commit(List.of(new Change(null, folder)));
            return folder;
        }
    }

    /**
     * The folder with this name in a folder, created if it does not exist.
     */
    public VaultEntry ensureFolder(UUID parent, String name) throws IOException {
        requireValid(name);
        synchronized (lock) {
            requireFolder(parent);
            Map<String, UUID> taken = names.get(parent);
            UUID existing = taken == null ? null : taken.get(nameKey(name));
            if (existing != null && byId.get(existing).isFolder()) {
                return byId.get(existing);
            }
        }
        return createFolder(parent, name);
    }

    /**
     * @throws StoreException INVALID_NAME, NAME_TAKEN (another item in the folder has the name), NOT_FOUND or IN_TRASH
     */
    public VaultEntry rename(UUID id, String newName) throws IOException {
        requireValid(newName);
        synchronized (lock) {
            VaultEntry e = require(id);
            if (e.isTrashed()) {
                throw new StoreException(StoreException.Kind.IN_TRASH, "Restore it from the trash first.");
            }
            if (nameTaken(e.parentId(), newName, e.id())) {
                throw new StoreException(StoreException.Kind.NAME_TAKEN, "\"" + newName + "\" already exists in this folder.");
            }
            VaultEntry renamed = e.withName(newName);
            commit(List.of(new Change(e, renamed)));
            return renamed;
        }
    }

    /**
     * Moves items into a folder. A name that is already taken there is changed to "name (1)". Nothing moves if any
     * item cannot.
     *
     * @throws StoreException CYCLE (into itself or something inside itself), NOT_A_FOLDER, NOT_FOUND, IN_TRASH
     */
    public List<VaultEntry> move(Collection<UUID> ids, UUID newParent) throws IOException {
        synchronized (lock) {
            requireFolder(newParent);
            List<VaultEntry> items = new ArrayList<>();
            for (UUID id : ids) {
                VaultEntry e = require(id);
                if (e.isTrashed() || isInTrash(e)) {
                    throw new StoreException(StoreException.Kind.IN_TRASH, "Restore items from the trash before moving them.");
                }
                if (e.isFolder()) {
                    boolean intoItself = e.id().equals(newParent);
                    boolean intoDescendant = !newParent.equals(VaultEntry.ROOT) && isWithin(byId.get(newParent), e.id());
                    if (intoItself || intoDescendant) {
                        throw new StoreException(StoreException.Kind.CYCLE, "A folder cannot be moved into itself.");
                    }
                    if (depthOf(newParent) + 1 + heightOf(e) > MAX_DEPTH) {
                        throw new StoreException(StoreException.Kind.TOO_MANY, "Folders would be nested too deeply.");
                    }
                }
                items.add(e);
            }
            List<Change> changes = new ArrayList<>();
            List<VaultEntry> result = new ArrayList<>();
            try {
                for (VaultEntry e : items) {
                    if (e.parentId().equals(newParent)) {
                        result.add(e);
                        continue;
                    }
                    // A name already taken in the new folder becomes "name (1)", counting what earlier items of this
                    // same call have already put there.
                    // The name is chosen before the item is put there: afterwards it would find itself.
                    VaultEntry moved = e.withParent(newParent).withName(uniqueNameIn(newParent, e.name(), e.id()));
                    Change step = new Change(e, moved);
                    apply(List.of(step));
                    changes.add(step);
                    result.add(moved);
                }
                if (!changes.isEmpty()) {
                    saveIndexNow();
                }
            } catch (IOException | RuntimeException ex) {
                rollback(changes);
                throw ex;
            }
            return result;
        }
    }

    /** Moves items to the trash. They keep their place in the tree, so Restore needs nothing else. */
    public void trash(Collection<UUID> ids) throws IOException {
        synchronized (lock) {
            long now = System.currentTimeMillis();
            List<Change> changes = new ArrayList<>();
            for (UUID id : ids) {
                VaultEntry e = byId.get(id);
                if (e != null && !e.isTrashed()) {
                    changes.add(new Change(e, e.withTrashedAt(now)));
                }
            }
            if (!changes.isEmpty()) {
                commit(changes);
            }
        }
    }

    /**
     * Brings items back from the trash. An item whose folder is gone or also in the trash goes to the top level, and a
     * name that is taken becomes "name (1)".
     */
    public void restore(Collection<UUID> ids) throws IOException {
        synchronized (lock) {
            List<Change> changes = new ArrayList<>();
            try {
                for (UUID id : ids) {
                    VaultEntry e = byId.get(id);
                    if (e == null || !e.isTrashed()) {
                        continue;
                    }
                    UUID parent = e.parentId();
                    VaultEntry parentEntry = byId.get(parent);
                    if (!parent.equals(VaultEntry.ROOT) && (parentEntry == null || !parentEntry.isFolder() || isInTrash(parentEntry))) {
                        parent = VaultEntry.ROOT;
                    }
                    // The name is chosen before the item goes back: afterwards it would find itself.
                    VaultEntry back = e.withTrashedAt(0).withParent(parent).withName(uniqueNameIn(parent, e.name(), e.id()));
                    Change step = new Change(e, back);
                    apply(List.of(step));
                    changes.add(step);
                }
                if (!changes.isEmpty()) {
                    saveIndexNow();
                }
            } catch (IOException | RuntimeException ex) {
                rollback(changes);
                throw ex;
            }
        }
    }

    /**
     * Deletes items and everything inside them for good. The index is saved first, then the containers are removed,
     * so a failure part-way leaves files that the next opening adopts into Recovered, never a broken entry.
     *
     * @return how many files were deleted
     */
    public int deleteForever(Collection<UUID> ids) throws IOException {
        List<UUID> containers = new ArrayList<>();
        synchronized (lock) {
            List<Change> changes = new ArrayList<>();
            Set<UUID> doomed = new LinkedHashSet<>();
            for (UUID id : ids) {
                collect(id, doomed);
            }
            for (UUID id : doomed) {
                VaultEntry e = byId.get(id);
                if (e != null) {
                    changes.add(new Change(e, null));
                    if (!e.isFolder()) {
                        containers.add(e.contentId());
                    }
                }
            }
            if (changes.isEmpty()) {
                return 0;
            }
            commit(changes);
        }
        for (UUID content : containers) {
            deleteContainer(content);
        }
        return containers.size();
    }

    /** Empties the trash. @return how many files were deleted */
    public int emptyTrash() throws IOException {
        List<UUID> top;
        synchronized (lock) {
            top = trash().stream().map(VaultEntry::id).toList();
        }
        return deleteForever(top);
    }

    private void collect(UUID id, Set<UUID> into) {
        if (!byId.containsKey(id) || !into.add(id)) {
            return;
        }
        for (UUID child : new ArrayList<>(childrenOf.getOrDefault(id, Set.of()))) {
            collect(child, into);
        }
    }

    private void checkRoom(int more) {
        if (byId.size() + more > VaultIndex.MAX_ENTRIES) {
            throw new StoreException(StoreException.Kind.TOO_MANY, "The vault is full (" + VaultIndex.MAX_ENTRIES + " items).");
        }
    }

    // ------------------------------------------------------------------ containers

    private static UUID parseContainerName(String fileName) {
        if (!fileName.endsWith(EXTENSION) || fileName.length() != 36 + EXTENSION.length()) {
            return null;
        }
        try {
            UUID id = UUID.fromString(fileName.substring(0, 36));
            return id.toString().equals(fileName.substring(0, 36)) ? id : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    Path containerPath(UUID contentId) {
        String text = contentId.toString();
        return dataDir.resolve(text.substring(0, 2)).resolve(text + EXTENSION);
    }

    private void deleteContainer(UUID contentId) {
        try {
            Files.deleteIfExists(containerPath(contentId));
        } catch (IOException e) {
            log.warn("A container could not be deleted and will be adopted into Recovered next time: {}", e.toString());
        }
    }

    /**
     * Encrypts a stream into a new container (a temporary file first, then an atomic rename) and returns its id.
     */
    private UUID writeContainer(InputStream plain, FileMetadata metadata) throws IOException {
        Path tmp = Files.createTempFile(dataDir, ".etvg-", ".part");
        try {
            FileHeader header;
            try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(tmp))) {
                header = FileCrypto.encrypt(userId, key, keyVersion, metadata, plain, out);
            }
            Path target = containerPath(header.fileId());
            Files.createDirectories(target.getParent());
            try {
                Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
            faults.at("container-written");
            return header.fileId();
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private FileMetadata metadataFor(String name, UUID parent, long size, long modified, String mime) {
        String folder = folderPath(parent);
        return new FileMetadata(name, folder.getBytes(StandardCharsets.UTF_8).length > FileMetadata.MAX_PATH_BYTES ? "" : folder,
                size, modified, mime);
    }

    /** The names of the folders above, for a container's own header, which is what recovery works from. */
    private String folderPath(UUID parent) {
        synchronized (lock) {
            StringBuilder b = new StringBuilder();
            for (VaultEntry e : path(parent)) {
                if (b.length() > 0) {
                    b.append('/');
                }
                b.append(e.name());
            }
            return b.toString();
        }
    }

    private InputStream openContainer(VaultEntry file) throws IOException {
        return new BufferedInputStream(Files.newInputStream(containerPath(file.contentId())));
    }

    /** Reads a header and checks it is the container this entry says it is (a swapped or renamed file is refused). */
    private FileHeader readHeader(VaultEntry file, InputStream in) throws IOException {
        FileHeader header = FileHeader.readFrom(in);
        if (!header.fileId().equals(file.contentId())) {
            throw new VaultException(VaultException.Kind.AUTHENTICATION_FAILED,
                    "The stored file is not the one this entry belongs to.");
        }
        return header;
    }

    // ------------------------------------------------------------------ reconcile

    /** @return true if containers were adopted */
    private boolean reconcile() throws IOException {
        Set<UUID> onDisk = new HashSet<>();
        List<UUID> unknown = new ArrayList<>();
        Set<UUID> known = new HashSet<>();
        for (VaultEntry e : byId.values()) {
            if (!e.isFolder()) {
                known.add(e.contentId());
            }
        }
        try (DirectoryStream<Path> shards = Files.newDirectoryStream(dataDir)) {
            for (Path shard : shards) {
                if (!Files.isDirectory(shard, LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                try (DirectoryStream<Path> files = Files.newDirectoryStream(shard, "*" + EXTENSION)) {
                    for (Path file : files) {
                        UUID id = parseContainerName(file.getFileName().toString());
                        if (id == null || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                            continue;
                        }
                        onDisk.add(id);
                        if (!known.contains(id)) {
                            unknown.add(id);
                        }
                    }
                }
            }
        }
        synchronized (lock) {
            missing.clear();
            for (UUID id : known) {
                if (!onDisk.contains(id)) {
                    missing.add(id);
                }
            }
        }
        boolean adopted = false;
        for (UUID id : unknown) {
            if (adopt(id)) {
                adopted = true;
            }
        }
        return adopted;
    }

    /** Puts a container the index does not know under Recovered, where its own header says it belongs. */
    private boolean adopt(UUID contentId) {
        FileMetadata metadata;
        try (InputStream in = new BufferedInputStream(Files.newInputStream(containerPath(contentId)))) {
            FileHeader header = FileHeader.readFrom(in);
            if (!header.fileId().equals(contentId)) {
                return false;
            }
            metadata = FileCrypto.readMetadata(userId, key, header);
        } catch (VaultException | IOException e) {
            log.warn("A container that is not in the index could not be opened and was left alone: {}", e.toString());
            return false;
        }
        synchronized (lock) {
            if (byId.size() >= VaultIndex.MAX_ENTRIES) {
                return false;
            }
            UUID folder = folderNamed(VaultEntry.ROOT, RECOVERED);
            for (String part : metadata.relativePath().replace('\\', '/').split("/")) {
                if (part.isEmpty() || part.equals(".") || part.equals("..")) {
                    continue;
                }
                folder = folderNamed(folder, nameFromFileSystem(part));
            }
            String name = uniqueNameIn(folder, nameFromFileSystem(metadata.name()));
            put(VaultEntry.file(UUID.randomUUID(), folder, name, contentId, metadata.size(), metadata.modifiedMillis(),
                    metadata.mimeType()));
            return true;
        }
    }

    /** The folder with this name under a parent, created in memory if it does not exist (the caller saves). */
    private UUID folderNamed(UUID parent, String name) {
        Map<String, UUID> taken = names.get(parent);
        UUID existing = taken == null ? null : taken.get(nameKey(name));
        if (existing != null && byId.get(existing).isFolder()) {
            return existing;
        }
        String unique = uniqueNameIn(parent, name);
        VaultEntry folder = VaultEntry.folder(UUID.randomUUID(), parent, unique, System.currentTimeMillis());
        put(folder);
        return folder.id();
    }

    // ------------------------------------------------------------------ adding files and folders

    private static final class Scan {
        long files;
        long bytes;
    }

    private static Scan scan(List<Path> sources) {
        Scan scan = new Scan();
        for (Path source : sources) {
            try {
                BasicFileAttributes attrs = Files.readAttributes(source, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (attrs.isRegularFile()) {
                    scan.files++;
                    scan.bytes += attrs.size();
                } else if (attrs.isDirectory()) {
                    scanDirectory(source, scan, 0);
                }
            } catch (IOException ignored) {
                // It will be reported as a problem when the add reaches it.
            }
        }
        return scan;
    }

    private static void scanDirectory(Path dir, Scan scan, int depth) {
        if (depth > MAX_DEPTH) {
            return;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            for (Path child : stream) {
                BasicFileAttributes attrs = Files.readAttributes(child, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (attrs.isRegularFile()) {
                    scan.files++;
                    scan.bytes += attrs.size();
                } else if (attrs.isDirectory()) {
                    scanDirectory(child, scan, depth + 1);
                }
            }
        } catch (IOException ignored) {
            // Counted as far as it could be read.
        }
    }

    /** The running state of one add. */
    private final class AddRun {
        final Scan total;
        final Listener listener;
        final BooleanSupplier cancelled;
        int filesAdded;
        int foldersCreated;
        int skipped;
        final List<String> problems = new ArrayList<>();
        long bytesDone;
        long lastEmit;
        String current = "";
        boolean canceled;

        AddRun(Scan total, Listener listener, BooleanSupplier cancelled) {
            this.total = total;
            this.listener = listener;
            this.cancelled = cancelled;
        }

        void problem(String text) {
            if (problems.size() < MAX_PROBLEMS) {
                problems.add(text);
            }
        }

        void emit(boolean force) {
            if (listener == null) {
                return;
            }
            long now = System.nanoTime();
            if (force || now - lastEmit > 50_000_000L) {
                lastEmit = now;
                listener.progress(new Progress(filesAdded, total.files, bytesDone, total.bytes, current));
            }
        }

        void check() {
            if (cancelled != null && cancelled.getAsBoolean()) {
                throw new CancellationException("Canceled.");
            }
        }
    }

    /**
     * Encrypts files and whole folders into a folder of the vault. A folder keeps its structure: it becomes a real
     * folder in the vault with its contents inside, each file encrypted. Links and anything that is not a regular
     * file are skipped (and counted), never followed. One file failing does not stop the others.
     *
     * <p>Progress reports files and bytes against the totals counted before the work starts. The index is saved every
     * few files and at the end, so a cancel or a crash keeps what was done.</p>
     *
     * @param parent    the folder to add into ({@link VaultEntry#ROOT} for the top level)
     * @param sources   files and folders from the file system
     * @param listener  progress, or null
     * @param cancelled polled while working, or null. Canceling stops cleanly and keeps what was already added.
     */
    public AddResult addPaths(UUID parent, List<Path> sources, Listener listener, BooleanSupplier cancelled) throws IOException {
        synchronized (lock) {
            requireFolder(parent);
        }
        AddRun run = new AddRun(scan(sources), listener, cancelled);
        run.emit(true);
        try {
            for (Path source : sources) {
                run.check();
                BasicFileAttributes attrs;
                try {
                    attrs = Files.readAttributes(source, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                } catch (IOException e) {
                    run.problem(source.getFileName() + ": could not be read");
                    continue;
                }
                if (attrs.isRegularFile()) {
                    addOneFile(parent, source, attrs, run);
                } else if (attrs.isDirectory()) {
                    addDirectory(parent, source, run, 0);
                } else {
                    run.skipped++;
                }
            }
        } catch (CancellationException e) {
            run.canceled = true;
        } finally {
            flushUnsaved(run);
        }
        run.emit(true);
        return new AddResult(run.filesAdded, run.foldersCreated, run.skipped, run.problems, run.canceled);
    }

    /** Convenience for one file. */
    public VaultEntry addFile(UUID parent, Path source) throws IOException {
        AddResult result = addPaths(parent, List.of(source), null, null);
        if (result.filesAdded() != 1) {
            throw new IOException(result.problems().isEmpty() ? "The file could not be added." : result.problems().getFirst());
        }
        synchronized (lock) {
            String name = nameFromFileSystem(source.getFileName().toString());
            Map<String, UUID> taken = names.get(parent);
            UUID id = taken == null ? null : taken.get(nameKey(name));
            if (id != null) {
                return byId.get(id);
            }
        }
        throw new IOException("The file was added under a different name.");
    }

    private void flushUnsaved(AddRun run) throws IOException {
        synchronized (lock) {
            if (!unsaved.isEmpty()) {
                List<Change> pending = new ArrayList<>(unsaved);
                try {
                    saveIndexNow();
                } catch (IOException | RuntimeException e) {
                    rollback(pending);
                    unsaved.clear();
                    throw e;
                }
            }
        }
    }

    private void addDirectory(UUID parent, Path dir, AddRun run, int depth) throws IOException {
        if (depth > MAX_DEPTH) {
            run.problem(dir.getFileName() + ": folders are nested too deeply");
            return;
        }
        UUID folder;
        synchronized (lock) {
            folder = findOrCreateFolder(parent, nameFromFileSystem(dir.getFileName() == null ? "folder" : dir.getFileName().toString()), run);
        }
        List<Path> children = new ArrayList<>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            for (Path child : stream) {
                children.add(child);
            }
        } catch (IOException e) {
            run.problem(dir.getFileName() + ": could not be read");
            return;
        }
        children.sort(Comparator.comparing(p -> p.getFileName().toString().toLowerCase(Locale.ROOT)));
        for (Path child : children) {
            run.check();
            BasicFileAttributes attrs;
            try {
                attrs = Files.readAttributes(child, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            } catch (IOException e) {
                run.problem(child.getFileName() + ": could not be read");
                continue;
            }
            if (attrs.isRegularFile()) {
                addOneFile(folder, child, attrs, run);
            } else if (attrs.isDirectory()) {
                addDirectory(folder, child, run, depth + 1);
            } else {
                run.skipped++;
            }
        }
    }

    /** Must be called under the lock. A folder with the same name is reused (so adding a folder twice merges). */
    private UUID findOrCreateFolder(UUID parent, String name, AddRun run) throws IOException {
        Map<String, UUID> taken = names.get(parent);
        UUID existing = taken == null ? null : taken.get(nameKey(name));
        if (existing != null && byId.get(existing).isFolder()) {
            return existing;
        }
        checkRoom(1);
        VaultEntry folder = VaultEntry.folder(UUID.randomUUID(), parent, uniqueNameIn(parent, name), System.currentTimeMillis());
        applyUnsaved(new Change(null, folder));
        run.foldersCreated++;
        return folder.id();
    }

    private void applyUnsaved(Change change) throws IOException {
        apply(List.of(change));
        unsaved.add(change);
        if (unsaved.size() >= SAVE_EVERY) {
            List<Change> pending = new ArrayList<>(unsaved);
            try {
                saveIndexNow();
            } catch (IOException | RuntimeException e) {
                rollback(pending);
                unsaved.clear();
                throw e;
            }
        }
    }

    private void addOneFile(UUID parent, Path source, BasicFileAttributes attrs, AddRun run) throws IOException {
        String name = nameFromFileSystem(source.getFileName().toString());
        run.current = name;
        run.check();
        synchronized (lock) {
            if (byId.size() >= VaultIndex.MAX_ENTRIES) {
                throw new StoreException(StoreException.Kind.TOO_MANY, "The vault is full (" + VaultIndex.MAX_ENTRIES + " items).");
            }
        }
        String mime = probeMime(source);
        UUID contentId;
        long before = run.bytesDone;
        try (InputStream in = new CountingInput(Files.newInputStream(source), n -> {
            run.bytesDone += n;
            run.emit(false);
        }, run.cancelled)) {
            contentId = writeContainer(in, metadataFor(name, parent, attrs.size(), attrs.lastModifiedTime().toMillis(), mime));
        } catch (CancellationException e) {
            run.bytesDone = before;
            throw e;
        } catch (IOException | RuntimeException e) {
            run.bytesDone = before + attrs.size();
            run.problem(source.getFileName() + ": " + (e instanceof StoreException ? e.getMessage() : "could not be encrypted"));
            return;
        }
        synchronized (lock) {
            VaultEntry entry = VaultEntry.file(UUID.randomUUID(), parent, uniqueNameIn(parent, name), contentId, attrs.size(),
                    attrs.lastModifiedTime().toMillis(), mime);
            applyUnsaved(new Change(null, entry));
        }
        run.filesAdded++;
        run.emit(true);
    }

    private static String probeMime(Path source) {
        try {
            String probed = Files.probeContentType(source);
            return probed == null || probed.getBytes(StandardCharsets.UTF_8).length > FileMetadata.MAX_MIME_BYTES ? "" : probed;
        } catch (IOException | RuntimeException e) {
            return "";
        }
    }

    // ------------------------------------------------------------------ content: read, replace

    /**
     * Reads a whole file into memory, for the built-in editor and viewer. Nothing is written to disk.
     *
     * @throws FileCrypto.TooLargeException if the content is longer than {@code maxBytes}
     * @throws VaultException               if the stored file does not verify
     */
    public byte[] readBytes(UUID fileId, long maxBytes) throws IOException {
        VaultEntry file;
        synchronized (lock) {
            file = requireFile(fileId);
        }
        try (InputStream in = openContainer(file)) {
            FileHeader header = readHeader(file, in);
            return FileCrypto.decryptToBytes(userId, key, header, in, maxBytes);
        } catch (java.nio.file.NoSuchFileException e) {
            throw new StoreException(StoreException.Kind.NOT_FOUND, "The stored file is missing.", e);
        }
    }

    /**
     * Decrypts one file to a path, which appears only if everything verified. Used to hand a file to another program.
     */
    public void decryptFile(UUID fileId, Path target, Path scratchDir) throws IOException {
        VaultEntry file;
        synchronized (lock) {
            file = requireFile(fileId);
        }
        try (InputStream in = openContainer(file)) {
            FileHeader header = readHeader(file, in);
            FileCrypto.decryptToFile(userId, key, header, in, target, scratchDir);
        } catch (java.nio.file.NoSuchFileException e) {
            throw new StoreException(StoreException.Kind.NOT_FOUND, "The stored file is missing.", e);
        }
    }

    /**
     * Replaces a file's content (the editor saving, or another program's edit coming back). The new content is
     * written to a new container first, then the entry is pointed at it, then the old container is deleted, so an
     * interruption leaves the old content intact. The entry keeps its id, name and place.
     *
     * @param modifiedMillis the new modified time, or 0 for now
     */
    public VaultEntry replaceContent(UUID fileId, InputStream data, long modifiedMillis) throws IOException {
        return replaceContent(fileId, data, modifiedMillis, null);
    }

    /**
     * Like {@link #replaceContent(UUID, InputStream, long)}, but refuses with {@link StoreException.Kind#CONFLICT} if the
     * content is no longer the one the caller started from, checked again at the moment of the switch so a save that
     * raced with another cannot overwrite it.
     *
     * @param expectedContentId the content the caller based its changes on, or null for "whatever is there"
     */
    public VaultEntry replaceContent(UUID fileId, InputStream data, long modifiedMillis, UUID expectedContentId) throws IOException {
        VaultEntry file;
        synchronized (lock) {
            file = requireFile(fileId);
            if (isInTrash(file)) {
                throw new StoreException(StoreException.Kind.IN_TRASH, "Restore it from the trash first.");
            }
            checkExpected(file, expectedContentId);
        }
        long modified = modifiedMillis > 0 ? modifiedMillis : System.currentTimeMillis();
        long[] counted = new long[1];
        UUID newContent;
        try (InputStream in = new CountingInput(data, n -> counted[0] += n, null)) {
            // The size is not known until the stream has been read, so the header carries a placeholder of 0
            // for the size; the index entry has the real one.
            newContent = writeContainer(in, metadataFor(file.name(), file.parentId(), 0, modified, file.mimeType()));
        }
        VaultEntry updated;
        synchronized (lock) {
            VaultEntry current = byId.get(fileId);
            if (current == null) {
                deleteContainer(newContent);
                throw new StoreException(StoreException.Kind.NOT_FOUND, "That file was deleted while it was being saved.");
            }
            try {
                checkExpected(current, expectedContentId);
            } catch (StoreException e) {
                deleteContainer(newContent);
                throw e;
            }
            updated = current.withContent(newContent, counted[0], modified, current.mimeType());
            try {
                commit(List.of(new Change(current, updated)));
            } catch (IOException | RuntimeException e) {
                deleteContainer(newContent);
                throw e;
            }
            missing.remove(current.contentId());
        }
        deleteContainer(file.contentId());
        return updated;
    }

    public VaultEntry replaceContent(UUID fileId, byte[] data) throws IOException {
        return replaceContent(fileId, new ByteArrayInputStream(data), 0);
    }

    /** Replaces a file's content with a file from the file system, keeping its modified time. */
    public VaultEntry replaceContent(UUID fileId, Path source) throws IOException {
        return replaceContent(fileId, source, null);
    }

    /** Like {@link #replaceContent(UUID, Path)} but refuses with CONFLICT if the content is not {@code expectedContentId} any more. */
    public VaultEntry replaceContent(UUID fileId, Path source, UUID expectedContentId) throws IOException {
        FileTime modified = Files.getLastModifiedTime(source);
        try (InputStream in = new BufferedInputStream(Files.newInputStream(source))) {
            return replaceContent(fileId, in, modified.toMillis(), expectedContentId);
        }
    }

    private static void checkExpected(VaultEntry current, UUID expectedContentId) {
        if (expectedContentId != null && !expectedContentId.equals(current.contentId())) {
            throw new StoreException(StoreException.Kind.CONFLICT,
                    "\"" + current.name() + "\" was changed in the vault after it was opened elsewhere.");
        }
    }

    /**
     * Stores a file from the file system next to an existing vault file as a new file named like it with " (edited copy)"
     * added (and a number if that is taken). Used when saving back would overwrite a newer version, so neither is lost.
     */
    public VaultEntry saveBesideAsCopy(UUID fileId, Path source) throws IOException {
        VaultEntry original;
        synchronized (lock) {
            original = requireFile(fileId);
            requireFolder(original.parentId());
            checkRoom(1);
        }
        String name = original.name();
        int dot = name.lastIndexOf('.');
        String wanted = dot > 0 ? name.substring(0, dot) + " (edited copy)" + name.substring(dot) : name + " (edited copy)";
        long modified = Files.getLastModifiedTime(source).toMillis();
        long size = Files.size(source);
        UUID contentId;
        try (InputStream in = new BufferedInputStream(Files.newInputStream(source))) {
            contentId = writeContainer(in, metadataFor(wanted, original.parentId(), size, modified, original.mimeType()));
        }
        synchronized (lock) {
            VaultEntry parent = byId.get(original.parentId());
            if (!VaultEntry.ROOT.equals(original.parentId()) && (parent == null || !parent.isFolder())) {
                deleteContainer(contentId);
                throw new StoreException(StoreException.Kind.NOT_FOUND, "The folder is gone.");
            }
            VaultEntry copy = VaultEntry.file(UUID.randomUUID(), original.parentId(), uniqueNameIn(original.parentId(), wanted),
                    contentId, size, modified, original.mimeType());
            try {
                commit(List.of(new Change(null, copy)));
            } catch (IOException | RuntimeException e) {
                deleteContainer(contentId);
                throw e;
            }
            return copy;
        }
    }

    /**
     * Creates a new file in the vault from bytes in memory (a new text file from a template, for example).
     */
    public VaultEntry createFile(UUID parent, String name, byte[] content, String mime) throws IOException {
        requireValid(name);
        synchronized (lock) {
            requireFolder(parent);
            if (nameTaken(parent, name, null)) {
                throw new StoreException(StoreException.Kind.NAME_TAKEN, "\"" + name + "\" already exists in this folder.");
            }
            checkRoom(1);
        }
        long now = System.currentTimeMillis();
        UUID contentId = writeContainer(new ByteArrayInputStream(content), metadataFor(name, parent, content.length, now, mime));
        synchronized (lock) {
            if (nameTaken(parent, name, null)) {
                deleteContainer(contentId);
                throw new StoreException(StoreException.Kind.NAME_TAKEN, "\"" + name + "\" already exists in this folder.");
            }
            VaultEntry entry = VaultEntry.file(UUID.randomUUID(), parent, name, contentId, content.length, now, mime);
            try {
                commit(List.of(new Change(null, entry)));
            } catch (IOException | RuntimeException e) {
                deleteContainer(contentId);
                throw e;
            }
            return entry;
        }
    }

    // ------------------------------------------------------------------ copy

    /**
     * Copies items (and everything inside folders) into a folder. Each file is decrypted and encrypted again into a
     * new container, without writing plaintext to disk, so the copy shares nothing with the original.
     */
    public CopyResult copy(Collection<UUID> ids, UUID newParent, Listener listener, BooleanSupplier cancelled) throws IOException {
        Scan total = new Scan();
        synchronized (lock) {
            requireFolder(newParent);
            for (UUID id : ids) {
                countFiles(require(id), total, 0);
            }
        }
        AddRun run = new AddRun(total, listener, cancelled);
        List<VaultEntry> created = new ArrayList<>();
        run.emit(true);
        try {
            for (UUID id : ids) {
                run.check();
                VaultEntry source;
                synchronized (lock) {
                    source = byId.get(id);
                }
                if (source != null) {
                    VaultEntry copy = copyEntry(source, newParent, run, 0);
                    if (copy != null) {
                        created.add(copy);
                    }
                }
            }
        } catch (CancellationException e) {
            run.canceled = true;
        } finally {
            flushUnsaved(run);
        }
        run.emit(true);
        return new CopyResult(created, run.problems, run.canceled);
    }

    private void countFiles(VaultEntry entry, Scan scan, int depth) {
        if (depth > MAX_DEPTH) {
            return;
        }
        if (!entry.isFolder()) {
            scan.files++;
            scan.bytes += entry.size();
            return;
        }
        for (UUID child : childrenOf.getOrDefault(entry.id(), Set.of())) {
            VaultEntry c = byId.get(child);
            if (c != null && !c.isTrashed()) {
                countFiles(c, scan, depth + 1);
            }
        }
    }

    private VaultEntry copyEntry(VaultEntry source, UUID parent, AddRun run, int depth) throws IOException {
        if (depth > MAX_DEPTH) {
            run.problem(source.name() + ": folders are nested too deeply");
            return null;
        }
        if (source.isFolder()) {
            VaultEntry folder;
            List<VaultEntry> children;
            synchronized (lock) {
                // Looked at before the copy exists, so copying a folder into itself cannot copy the copy.
                children = children(source.id());
                checkRoom(1);
                folder = VaultEntry.folder(UUID.randomUUID(), parent, uniqueNameIn(parent, source.name()), System.currentTimeMillis());
                applyUnsaved(new Change(null, folder));
            }
            run.foldersCreated++;
            for (VaultEntry child : children) {
                run.check();
                copyEntry(child, folder.id(), run, depth + 1);
            }
            return folder;
        }
        run.current = source.name();
        UUID newContent;
        long before = run.bytesDone;
        try {
            newContent = transcode(source, parent, run);
        } catch (CancellationException e) {
            run.bytesDone = before;
            throw e;
        } catch (IOException | RuntimeException e) {
            run.bytesDone = before + source.size();
            run.problem(source.name() + ": could not be copied");
            return null;
        }
        VaultEntry copy;
        synchronized (lock) {
            copy = VaultEntry.file(UUID.randomUUID(), parent, uniqueNameIn(parent, source.name()), newContent, source.size(),
                    source.modifiedMillis(), source.mimeType());
            applyUnsaved(new Change(null, copy));
        }
        run.filesAdded++;
        run.emit(true);
        return copy;
    }

    /** Decrypts a container and encrypts it again, through a pipe, so no plaintext touches the disk. */
    private UUID transcode(VaultEntry source, UUID parent, AddRun run) throws IOException {
        PipedOutputStream pipeOut = new PipedOutputStream();
        PipedInputStream pipeIn = new PipedInputStream(pipeOut, 64 * 1024);
        Throwable[] failure = new Throwable[1];
        Thread reader = new Thread(() -> {
            try (InputStream in = openContainer(source); PipedOutputStream out = pipeOut) {
                FileHeader header = readHeader(source, in);
                FileCrypto.decrypt(userId, key, header, in, out);
            } catch (Throwable t) {
                failure[0] = t;
            }
        }, "etvg-vault-copy");
        reader.setDaemon(true);
        reader.start();
        try (InputStream in = new CountingInput(pipeIn, n -> {
            run.bytesDone += n;
            run.emit(false);
        }, run.cancelled)) {
            UUID id = writeContainer(in, metadataFor(source.name(), parent, source.size(), source.modifiedMillis(), source.mimeType()));
            reader.join();
            if (failure[0] != null) {
                deleteContainer(id);
                throw new IOException("The original could not be read.", failure[0]);
            }
            return id;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted.", e);
        } catch (IOException | RuntimeException e) {
            reader.interrupt();
            throw e;
        }
    }

    // ------------------------------------------------------------------ decrypting to the file system

    private record PlannedFile(VaultEntry entry, Path target) {
    }

    /**
     * Decrypts items to a folder on the file system: any number of files and whole folders at once. A folder is
     * recreated with its structure (empty folders too); a file whose name is taken gets "(1)" and nothing is ever
     * overwritten. Each file appears only after it fully verified, so a damaged one is reported and skipped, and the
     * rest go on. Names are cleaned for the file system and can never place a file outside {@code targetRoot}.
     *
     * @param scratchDir where plaintext is held until a file has verified
     */
    public DecryptResult decrypt(Collection<UUID> ids, Path targetRoot, Path scratchDir, Listener listener,
                                 BooleanSupplier cancelled) throws IOException {
        return decrypt(ids, targetRoot, scratchDir, ConflictMode.KEEP_BOTH, listener, cancelled);
    }

    /**
     * Files and folders in the target folder that decrypting these items would collide with: a file that already has
     * the name of a file about to be written. Folders are not listed because they merge. Nothing is written.
     *
     * @return the existing paths, in the order they would be written
     */
    public List<Path> existingTargets(Collection<UUID> ids, Path targetRoot) {
        Path root = targetRoot.toAbsolutePath().normalize();
        List<PlannedFile> plan = new ArrayList<>();
        List<Path> folders = new ArrayList<>();
        Scan total = new Scan();
        synchronized (lock) {
            for (UUID id : ids) {
                plan(require(id), root, plan, folders, total, 0);
            }
        }
        List<Path> existing = new ArrayList<>();
        Set<Path> seen = new HashSet<>();
        for (PlannedFile item : plan) {
            if (seen.add(item.target()) && Files.exists(item.target(), LinkOption.NOFOLLOW_LINKS)) {
                existing.add(item.target());
            }
        }
        return existing;
    }

    /**
     * Same as {@link #decrypt(Collection, Path, Path, Listener, BooleanSupplier)} with the choice of what to do about
     * files that already exist in the target folder.
     *
     * <p>With {@link ConflictMode#OVERWRITE} an existing file is replaced, but only after the new one fully verified, and
     * a folder standing where a file should go is never replaced (that file is reported instead). Two selected files that
     * would write the same name in this one run never overwrite each other: the second gets a number.</p>
     */
    public DecryptResult decrypt(Collection<UUID> ids, Path targetRoot, Path scratchDir, ConflictMode mode, Listener listener,
                                 BooleanSupplier cancelled) throws IOException {
        Path root = targetRoot.toAbsolutePath().normalize();
        Files.createDirectories(root);
        List<PlannedFile> plan = new ArrayList<>();
        List<Path> folders = new ArrayList<>();
        Scan total = new Scan();
        synchronized (lock) {
            for (UUID id : ids) {
                plan(require(id), root, plan, folders, total, 0);
            }
        }
        AddRun run = new AddRun(total, listener, cancelled);
        int[] foldersMade = new int[1];
        Set<Path> writtenThisRun = new HashSet<>();
        run.emit(true);
        try {
            for (Path folder : folders) {
                run.check();
                try {
                    if (!Files.isDirectory(folder)) {
                        Files.createDirectories(folder);
                        foldersMade[0]++;
                    }
                } catch (IOException e) {
                    run.problem(folder.getFileName() + ": the folder could not be created");
                }
            }
            for (PlannedFile item : plan) {
                run.check();
                decryptOne(item, scratchDir, mode, writtenThisRun, run);
            }
        } catch (CancellationException e) {
            run.canceled = true;
        }
        run.emit(true);
        return new DecryptResult(run.filesAdded, foldersMade[0], run.problems, run.canceled);
    }

    private void plan(VaultEntry entry, Path folder, List<PlannedFile> plan, List<Path> folders, Scan total, int depth) {
        if (depth > MAX_DEPTH) {
            return;
        }
        String name = PathNames.cleanName(entry.name());
        if (entry.isFolder()) {
            Path dir = folder.resolve(name).normalize();
            if (!dir.startsWith(folder)) {
                return;
            }
            folders.add(dir);
            List<VaultEntry> kids = new ArrayList<>();
            for (UUID child : childrenOf.getOrDefault(entry.id(), Set.of())) {
                VaultEntry c = byId.get(child);
                if (c != null && !c.isTrashed()) {
                    kids.add(c);
                }
            }
            kids.sort(BY_KIND_THEN_NAME);
            for (VaultEntry kid : kids) {
                plan(kid, dir, plan, folders, total, depth + 1);
            }
        } else {
            Path target = folder.resolve(name).normalize();
            if (!target.startsWith(folder)) {
                return;
            }
            plan.add(new PlannedFile(entry, target));
            total.files++;
            total.bytes += entry.size();
        }
    }

    private void decryptOne(PlannedFile item, Path scratchDir, ConflictMode mode, Set<Path> writtenThisRun, AddRun run) {
        VaultEntry entry = item.entry();
        run.current = entry.name();
        long before = run.bytesDone;
        try {
            Files.createDirectories(item.target().getParent());
            Path target = item.target();
            boolean clash = Files.exists(target, LinkOption.NOFOLLOW_LINKS);
            if (mode == ConflictMode.OVERWRITE && clash && Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS)) {
                // Never replace a folder with a file.
                run.problem(entry.name() + ": a folder with that name is in the way, so it was not decrypted");
                run.bytesDone = before + entry.size();
                run.emit(true);
                return;
            }
            if (mode == ConflictMode.KEEP_BOTH || writtenThisRun.contains(target)) {
                target = PathNames.uniqueTarget(target);
            }
            writtenThisRun.add(target);
            long[] seen = new long[1];
            try (InputStream raw = openContainer(entry)) {
                FileHeader header = readHeader(entry, raw);
                try (InputStream in = new CountingInput(raw, n -> {
                    // What is read is ciphertext, a little larger than the plaintext, so it is capped at the file's size.
                    seen[0] = Math.min(entry.size(), seen[0] + n);
                    run.bytesDone = before + seen[0];
                    run.emit(false);
                }, run.cancelled)) {
                    FileCrypto.decryptToFile(userId, key, header, in, target, scratchDir);
                }
            }
            try {
                Files.setLastModifiedTime(target, FileTime.fromMillis(entry.modifiedMillis()));
            } catch (IOException | RuntimeException ignored) {
                // Cosmetic.
            }
            run.filesAdded++;
        } catch (CancellationException e) {
            run.bytesDone = before;
            throw e;
        } catch (VaultException e) {
            run.problem(entry.name() + ": " + (e.kind() == VaultException.Kind.AUTHENTICATION_FAILED
                    ? "damaged or changed, so it was not decrypted" : "needs a newer version of the program"));
        } catch (java.nio.file.NoSuchFileException e) {
            run.problem(entry.name() + ": the stored file is missing");
        } catch (IOException | RuntimeException e) {
            run.problem(entry.name() + ": could not be decrypted");
        }
        run.bytesDone = before + entry.size();
        run.emit(true);
    }

    // ------------------------------------------------------------------ closing

    @Override
    public void close() {
        synchronized (lock) {
            if (closed) {
                return;
            }
            closed = true;
        }
        try {
            if (fileLock != null) {
                fileLock.release();
            }
            if (lockChannel != null) {
                lockChannel.close();
            }
        } catch (IOException e) {
            log.warn("The vault lock could not be released cleanly: {}", e.toString());
        }
    }

    // ------------------------------------------------------------------ helpers

    /** Counts what is read, and stops the work when asked. */
    private static final class CountingInput extends FilterInputStream {
        private final java.util.function.LongConsumer onRead;
        private final BooleanSupplier cancelled;

        CountingInput(InputStream in, java.util.function.LongConsumer onRead, BooleanSupplier cancelled) {
            super(in);
            this.onRead = onRead;
            this.cancelled = cancelled;
        }

        private void check() {
            if (cancelled != null && cancelled.getAsBoolean()) {
                throw new CancellationException("Canceled.");
            }
        }

        @Override
        public int read() throws IOException {
            check();
            int b = super.read();
            if (b >= 0) {
                onRead.accept(1);
            }
            return b;
        }

        @Override
        public int read(byte[] buffer, int off, int len) throws IOException {
            check();
            int n = super.read(buffer, off, len);
            if (n > 0) {
                onRead.accept(n);
            }
            return n;
        }
    }
}
