package net.englandtechnologies.vaultApp.vault;

import net.englandtechnologies.crypto.vault.VaultEntry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Opening a vault file in another program (Word, GIMP, a code editor) and getting the changes back.
 *
 * <p>The file is decrypted into the scratch folder, {@code <scratch>/<account id>/<random id>/<real name>}, and the
 * other program is started on it. The folder is then watched: when the program saves (in place, or by writing a new
 * file and renaming it over the old one, as many do) and the file has stopped changing for a moment, it is encrypted
 * back into the vault, replacing the content of the same entry. So there is nothing to remember to press, and an
 * edit is never lost because a window was closed.</p>
 *
 * <p>The decrypted copy is plaintext on disk, which is the price of using another program. It is removed (one
 * overwrite, then delete) when the session is finished, discarded, or when the vault locks. A session ends with a
 * final save first. If that save fails, the copy is <b>kept</b> and the failure is reported, never dropped silently,
 * and the next unlock offers to save it into the vault ({@link #importLeftovers}).</p>
 *
 * <p>Changes are noticed by looking at the file's size and modified time twice a second. That is deliberately
 * simpler than file system notifications, which behave differently on every platform and miss
 * replace-by-rename on some.</p>
 */
public final class EditSessions implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(EditSessions.class);
    private static final String SAVED_MARKER = ".saved";
    public static final String UNSAVED_FOLDER = "Unsaved edits";

    /** What the window wants to know. Called on the polling thread: hop to your own thread if you need to. */
    public interface Events {
        /** A change was saved into the vault. */
        default void saved(Session session, VaultEntry updated) {
        }

        /** Something went wrong with a session (the text is for the person). */
        default void problem(Session session, String message) {
        }

        /** The list of sessions changed. */
        default void changed() {
        }
    }

    /** One file open in another program. */
    public final class Session {
        private final UUID id = UUID.randomUUID();
        private final UUID fileId;
        private final String displayName;
        private final Path directory;
        private final Path file;
        private final Instant openedAt = Instant.now();
        // What a look at the file showed: size, modified time (nanoseconds) and the file's identity, which changes when a
        // program saves by writing a new file and renaming it over the old one.
        private long[] seen = {-1, -1, -1};
        private long[] saved = {-1, -1, -1};
        // nanoTime has an arbitrary origin (it can be negative), so these start at "now", never at 0.
        private long changedAtNanos = System.nanoTime();
        private long retryAtNanos = System.nanoTime();
        private Instant lastSavedAt;
        private String problem;
        private boolean orphaned;
        // The content this copy was made from, so a save cannot silently overwrite a newer version made meanwhile.
        private UUID contentId;

        private Session(UUID fileId, String displayName, Path directory, Path file) {
            this.fileId = fileId;
            this.displayName = displayName;
            this.directory = directory;
            this.file = file;
        }

        public UUID entryId() {
            return fileId;
        }

        public String name() {
            return displayName;
        }

        public Path file() {
            return file;
        }

        public Instant openedAt() {
            return openedAt;
        }

        /** @return when the last change was saved into the vault, or null if none yet */
        public synchronized Instant lastSavedAt() {
            return lastSavedAt;
        }

        /** @return true if the program has saved changes that are not in the vault yet */
        public synchronized boolean hasUnsavedChanges() {
            long[] now = stat();
            return now != null && !java.util.Arrays.equals(now, saved);
        }

        /** @return the last problem, or null */
        public synchronized String problem() {
            return problem;
        }

        private long[] stat() {
            try {
                BasicFileAttributes a = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (!a.isRegularFile()) {
                    return null;
                }
                return new long[]{a.size(), a.lastModifiedTime().to(TimeUnit.NANOSECONDS), a.fileKey() == null ? 0 : a.fileKey().hashCode()};
            } catch (IOException e) {
                return null;
            }
        }
    }

    private final VaultStore store;
    private final String accountId;
    private final Path accountScratch;
    private final FileOpener opener;
    private final Events events;
    private final long debounceNanos;
    private final Map<UUID, Session> sessions = new LinkedHashMap<>();
    private final ScheduledExecutorService poller;

    /**
     * @param scratchRoot    the scratch folder (it holds a subfolder per account)
     * @param pollMillis     how often the files are looked at (500 is right for people; tests use less)
     * @param debounceMillis how long a file must stay unchanged before it is saved (so a program in the middle of
     *                       writing is never saved half-written)
     */
    public EditSessions(VaultStore store, UUID accountId, Path scratchRoot, FileOpener opener, Events events,
                        long pollMillis, long debounceMillis) {
        this.store = store;
        this.accountId = accountId.toString();
        this.accountScratch = scratchRoot.resolve(this.accountId);
        this.opener = opener;
        this.events = events == null ? new Events() {
        } : events;
        this.debounceNanos = TimeUnit.MILLISECONDS.toNanos(debounceMillis);
        this.poller = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "etvg-edit-watch");
            t.setDaemon(true);
            return t;
        });
        poller.scheduleWithFixedDelay(this::tick, pollMillis, pollMillis, TimeUnit.MILLISECONDS);
    }

    public EditSessions(VaultStore store, UUID accountId, Path scratchRoot, FileOpener opener, Events events) {
        this(store, accountId, scratchRoot, opener, events, 500, 1000);
    }

    // ------------------------------------------------------------------ opening

    /**
     * Decrypts a file into the scratch folder and opens it in the system's program for it. If it is already open, the
     * program is started on the same copy again.
     *
     * @throws IOException if it cannot be decrypted or no program could be started (nothing is left on disk then)
     */
    public Session open(UUID fileId) throws IOException {
        Session existing;
        synchronized (sessions) {
            existing = sessions.get(fileId);
        }
        if (existing != null) {
            opener.open(existing.file());
            return existing;
        }
        VaultEntry entry = store.get(fileId).orElseThrow(() ->
                new StoreException(StoreException.Kind.NOT_FOUND, "That file no longer exists."));
        Path directory = accountScratch.resolve(UUID.randomUUID().toString());
        Files.createDirectories(directory);
        try {
            Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Not a POSIX file system: the user profile's own permissions apply.
        }
        Path file = directory.resolve(PathNames.cleanName(entry.name()));
        Session session = new Session(fileId, entry.name(), directory, file);
        session.contentId = entry.contentId();
        try {
            store.decryptFile(fileId, file, directory);
            // Dated well in the past, so whatever the other program saves later has a different time even on file
            // systems that only keep whole seconds.
            try {
                Files.setLastModifiedTime(file, java.nio.file.attribute.FileTime.fromMillis(
                        Math.min(entry.modifiedMillis(), System.currentTimeMillis() - 3_600_000L)));
            } catch (IOException ignored) {
                // Only a safeguard.
            }
            synchronized (session) {
                long[] now = session.stat();
                session.seen = now.clone();
                session.saved = now.clone();
            }
            opener.open(file);
        } catch (IOException | RuntimeException e) {
            SecureDelete.deleteTree(directory);
            throw e;
        }
        synchronized (sessions) {
            sessions.put(fileId, session);
        }
        events.changed();
        return session;
    }

    public List<Session> sessions() {
        synchronized (sessions) {
            return new ArrayList<>(sessions.values());
        }
    }

    public boolean any() {
        synchronized (sessions) {
            return !sessions.isEmpty();
        }
    }

    // ------------------------------------------------------------------ watching

    private void tick() {
        try {
            for (Session session : sessions()) {
                look(session);
            }
        } catch (RuntimeException e) {
            log.warn("Watching an edited file failed: {}", e.toString());
        }
    }

    private void look(Session s) {
        boolean save = false;
        synchronized (s) {
            long[] now = s.stat();
            if (now == null) {
                return; // the program may be in the middle of replacing the file
            }
            long clock = System.nanoTime();
            if (!java.util.Arrays.equals(now, s.seen)) {
                s.seen = now.clone();
                s.changedAtNanos = clock;
            }
            boolean differs = !java.util.Arrays.equals(s.seen, s.saved);
            save = differs && !s.orphaned && clock - s.changedAtNanos >= debounceNanos && clock - s.retryAtNanos >= 0;
        }
        if (save) {
            saveIfChanged(s);
        }
    }

    /**
     * Saves the file into the vault if the program changed it since the last save.
     *
     * @return false if the save failed (the copy is kept and the problem is reported)
     */
    private boolean saveIfChanged(Session s) {
        synchronized (s) {
            long[] before = s.stat();
            if (before == null) {
                return true;
            }
            if (java.util.Arrays.equals(before, s.saved)) {
                return true;
            }
            try {
                VaultEntry updated = store.replaceContent(s.fileId, s.file, s.contentId);
                s.contentId = updated.contentId();
                long[] after = s.stat();
                // If the program wrote again while it was being read, the stored copy is older than the file: leave
                // it marked as changed, and the next look saves again.
                if (after != null && java.util.Arrays.equals(after, before)) {
                    s.saved = before.clone();
                }
                s.lastSavedAt = Instant.now();
                s.problem = null;
                events.saved(s, updated);
                events.changed();
                return true;
            } catch (StoreException e) {
                if (e.kind() == StoreException.Kind.CONFLICT) {
                    return saveConflictCopy(s, before);
                }
                s.problem = e.kind() == StoreException.Kind.NOT_FOUND
                        ? "\"" + s.displayName + "\" was deleted from the vault, so its changes could not be saved."
                        : e.getMessage();
                s.orphaned = e.kind() == StoreException.Kind.NOT_FOUND || e.kind() == StoreException.Kind.IN_TRASH;
                s.retryAtNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                events.problem(s, s.problem);
                return false;
            } catch (IOException | RuntimeException e) {
                s.problem = "\"" + s.displayName + "\" could not be saved into the vault: " + e.getMessage();
                s.retryAtNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                log.warn("Saving an edited file failed: {}", e.toString());
                events.problem(s, s.problem);
                return false;
            }
        }
    }

    /**
     * The vault's version changed while the other program had its copy open. Nothing is overwritten: what the program saved
     * goes in beside it as a new file. Later saves are based on the version that is in the vault now.
     */
    private boolean saveConflictCopy(Session s, long[] before) {
        try {
            VaultEntry copy = store.saveBesideAsCopy(s.fileId, s.file);
            s.saved = before.clone();
            s.contentId = store.get(s.fileId).map(VaultEntry::contentId).orElse(s.contentId);
            s.problem = null;
            events.problem(s, "\"" + s.displayName + "\" was changed in the vault while it was open elsewhere. Your version was saved as \""
                    + copy.name() + "\" and the vault's newer version was left as it is.");
            events.changed();
            return true;
        } catch (IOException | RuntimeException e) {
            s.problem = "\"" + s.displayName + "\" was changed in the vault while it was open elsewhere, and your version could not be saved beside it: "
                    + e.getMessage();
            s.retryAtNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            events.problem(s, s.problem);
            return false;
        }
    }

    // ------------------------------------------------------------------ ending sessions

    /**
     * Ends a session: saves what is unsaved, removes the decrypted copy, and forgets the session.
     *
     * @return false if the final save failed. The session stays open and the copy stays, so nothing is lost.
     */
    public boolean finish(Session session) {
        if (!saveIfChanged(session)) {
            return false;
        }
        return remove(session, true);
    }

    /**
     * Ends a session without saving. The decrypted copy is removed and any unsaved changes in it are gone.
     */
    public void discard(Session session) {
        remove(session, false);
    }

    private boolean remove(Session session, boolean saved) {
        synchronized (sessions) {
            sessions.remove(session.fileId, session);
        }
        boolean wiped = SecureDelete.deleteTree(session.directory);
        if (!wiped) {
            // Another program still holds the file (Windows does that). Mark it so the next start wipes it without
            // offering it back as an unsaved edit.
            try {
                if (saved) {
                    Files.createFile(session.directory.resolve(SAVED_MARKER));
                }
            } catch (IOException ignored) {
                // Nothing more can be done.
            }
            events.problem(session, "The temporary copy of \"" + session.displayName
                    + "\" could not be removed yet. It will be removed the next time the program starts.");
        }
        events.changed();
        return wiped;
    }

    /**
     * Ends every session (the vault is locking, the person is signing out, or the program is closing): each gets a
     * final save, then its copy is removed.
     *
     * @return the names of the files whose final save failed. Their copies were kept, and the next unlock offers them
     * back.
     */
    public List<String> closeAll() {
        List<String> failed = new ArrayList<>();
        for (Session session : sessions()) {
            if (!finish(session)) {
                failed.add(session.displayName);
                synchronized (sessions) {
                    sessions.remove(session.fileId, session); // the copy stays on disk for the next unlock to offer
                }
            }
        }
        events.changed();
        return failed;
    }

    @Override
    public void close() {
        poller.shutdownNow();
    }

    // ------------------------------------------------------------------ after a crash

    /**
     * What an earlier run left in the scratch folder for this account: decrypted copies whose changes may never have
     * reached the vault.
     *
     * @param scratchRoot the scratch folder
     * @param active      the folders of sessions that are open right now (not leftovers)
     * @return the folders that hold a possibly unsaved copy. Folders marked as already saved are wiped here and are not
     * returned.
     */
    public static List<Path> leftovers(Path scratchRoot, UUID accountId, List<Path> active) {
        Path mine = scratchRoot.resolve(accountId.toString());
        List<Path> found = new ArrayList<>();
        if (!Files.isDirectory(mine, LinkOption.NOFOLLOW_LINKS)) {
            return found;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(mine)) {
            for (Path dir : stream) {
                if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS) || active.contains(dir)) {
                    continue;
                }
                if (Files.exists(dir.resolve(SAVED_MARKER))) {
                    SecureDelete.deleteTree(dir);
                } else {
                    found.add(dir);
                }
            }
        } catch (IOException e) {
            log.warn("The scratch folder could not be read: {}", e.toString());
        }
        return found;
    }

    /** The leftovers of this account that are not part of a session open now. */
    public List<Path> leftovers(Path scratchRoot) {
        List<Path> active = new ArrayList<>();
        for (Session s : sessions()) {
            active.add(s.directory);
        }
        return leftovers(scratchRoot, UUID.fromString(accountId), active);
    }

    /**
     * Puts the leftover copies into the vault, under {@code Recovered/Unsaved edits}, and removes them from the
     * scratch folder. A copy that cannot be added stays where it is.
     *
     * @return how many files were saved
     */
    public int importLeftovers(Path scratchRoot) throws IOException {
        List<Path> folders = leftovers(scratchRoot);
        if (folders.isEmpty()) {
            return 0;
        }
        VaultEntry recovered = store.ensureFolder(VaultEntry.ROOT, VaultStore.RECOVERED);
        VaultEntry target = store.ensureFolder(recovered.id(), UNSAVED_FOLDER);
        int saved = 0;
        for (Path dir : folders) {
            List<Path> files = new ArrayList<>();
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
                for (Path f : stream) {
                    if (Files.isRegularFile(f, LinkOption.NOFOLLOW_LINKS) && !f.getFileName().toString().equals(SAVED_MARKER)) {
                        files.add(f);
                    }
                }
            }
            VaultStore.AddResult result = store.addPaths(target.id(), files, null, null);
            saved += result.filesAdded();
            if (result.problems().isEmpty() && !result.canceled()) {
                SecureDelete.deleteTree(dir);
            }
        }
        return saved;
    }

    /** Removes the leftover copies without saving them. */
    public void discardLeftovers(Path scratchRoot) {
        for (Path dir : leftovers(scratchRoot)) {
            SecureDelete.deleteTree(dir);
        }
    }
}
