package net.englandtechnologies.vaultApp.vault;

import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.crypto.vault.KeySlot;
import net.englandtechnologies.crypto.vault.SlotType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * A local copy of an account's key slots, so the vault can still be unlocked when the server cannot be reached,
 * and the vault folder the person chose. Nothing in here is secret: the slots are wrapped under a key that comes
 * from the password, and the salt and cost parameters are the same public values the server gives to anyone who
 * asks. They are kept because without them the password cannot be turned into a key without the server.
 *
 * <p>A copy can be stale (the password may have been changed on another computer), so the program replaces it at
 * every successful unlock. Files are written by renaming a finished temporary file, so a crash never leaves half a
 * file, and a file that cannot be read is treated as missing.</p>
 */
public final class VaultCache {

    private static final Logger log = LoggerFactory.getLogger(VaultCache.class);

    /**
     * @param salt     the account's 16 byte salt from prelogin
     * @param params   the account's Argon2 cost from prelogin
     * @param version  the parameter set version from prelogin
     * @param revision the server's revision of the slots
     */
    public record Entry(String userId, String username, byte[] salt, KdfParameters params, int version, int revision,
                        List<KeySlot> slots) {
        public Entry {
            salt = salt.clone();
            slots = List.copyOf(slots);
        }

        @Override
        public byte[] salt() {
            return salt.clone();
        }
    }

    private static final java.time.format.DateTimeFormatter BACKUP_STAMP = java.time.format.DateTimeFormatter
            .ofPattern("yyyyMMdd-HHmmssSSS").withZone(java.time.ZoneOffset.UTC);
    private static final String SLOTS_FILE = "slots.json";
    private static final String FOLDER_FILE = "vault-location.txt";
    private static final String USERNAME_FILE = "username.txt";

    private final Path root;
    private final JsonMapper mapper = JsonMapper.builder().build();

    /**
     * @param root the folder that holds one subfolder per account (created when first needed). Each account's
     *             files are {@code <root>/<account id>/slots.json}, {@code vault-location.txt} and {@code username.txt}
     */
    public VaultCache(Path root) {
        this.root = root;
    }

    /**
     * @return the folder for the real application: {@code <app data>/users}, see {@code AppDirectories}
     */
    public static Path defaultRoot() {
        return net.englandtechnologies.utilities.AppDirectories.users();
    }

    // ------------------------------------------------------------------ slots

    public Optional<Entry> load(String userId) {
        return readEntry(userId, file(userId, SLOTS_FILE));
    }

    private Optional<Entry> readEntry(String userId, Path file) {
        if (!Files.isRegularFile(file)) {
            return Optional.empty();
        }
        try {
            JsonNode n = mapper.readTree(Files.readString(file, StandardCharsets.UTF_8));
            List<KeySlot> slots = new ArrayList<>();
            for (JsonNode s : n.path("slots")) {
                slots.add(new KeySlot(UUID.fromString(s.path("slotId").asString()), SlotType.valueOf(s.path("type").asString()),
                        s.path("slotVersion").asInt(), s.path("kdfFlags").asInt(), s.path("vaultKeyVersion").asInt(),
                        Base64.getUrlDecoder().decode(s.path("wrapped").asString())));
            }
            byte[] salt = Base64.getUrlDecoder().decode(n.path("salt").asString());
            if (salt.length != 16 || !userId.equals(n.path("userId").asString())) {
                throw new IllegalArgumentException("unexpected content");
            }
            KdfParameters params = new KdfParameters(n.path("iterations").asInt(), n.path("memoryKiB").asInt(),
                    n.path("parallelism").asInt());
            return Optional.of(new Entry(userId, n.path("username").asString(), salt, params, n.path("version").asInt(),
                    n.path("revision").asInt(), slots));
        } catch (IOException | RuntimeException e) {
            // Unreadable, damaged or from a different layout: behave as if there were no copy. The server is asked next time.
            log.warn("The local vault key copy could not be read and is ignored: {}", e.toString());
            return Optional.empty();
        }
    }

    public void save(Entry entry) throws IOException {
        write(file(entry.userId(), SLOTS_FILE), toJson(entry));
        try {
            // A hint for a person looking at the folder. It is never trusted or read back by the program.
            write(file(entry.userId(), USERNAME_FILE), entry.username());
        } catch (IOException e) {
            log.warn("The username hint could not be written: {}", e.toString());
        }
    }

    private String toJson(Entry entry) throws IOException {
        ObjectNode n = mapper.createObjectNode().put("userId", entry.userId()).put("username", entry.username())
                .put("salt", Base64.getUrlEncoder().withoutPadding().encodeToString(entry.salt()))
                .put("iterations", entry.params().iterations()).put("memoryKiB", entry.params().memoryKiB())
                .put("parallelism", entry.params().parallelism()).put("version", entry.version())
                .put("revision", entry.revision());
        ArrayNode slots = n.putArray("slots");
        for (KeySlot s : entry.slots()) {
            slots.addObject().put("slotId", s.slotId().toString()).put("type", s.type().name())
                    .put("slotVersion", s.slotVersion()).put("kdfFlags", s.kdfFlags())
                    .put("vaultKeyVersion", s.vaultKeyVersion())
                    .put("wrapped", Base64.getUrlEncoder().withoutPadding().encodeToString(s.wrapped()));
        }
        return mapper.writeValueAsString(n);
    }

    /**
     * Keeps a dated copy of key slots that are about to be replaced, next to the current copy, and proves the copy by reading it back
     * and comparing it with what was meant to be written. The caller replaces the slots on the server only after this returns.
     * Nothing is ever deleted here, and nothing in the copy is secret (see the class description).
     *
     * @param reason a short label for the file name, lower case letters and dashes only (for example {@code repair})
     * @return the name of the file, inside the account's folder
     * @throws IOException if the copy could not be written, or what was read back is not what was written
     */
    public String backUpSlots(Entry entry, String reason, Instant at) throws IOException {
        return backUpSlots(entry, reason, at, file -> { });
    }

    /** As {@link #backUpSlots(Entry, String, Instant)}; {@code afterWrite} runs on the finished file before it is read back (tests damage it there). */
    String backUpSlots(Entry entry, String reason, Instant at, java.util.function.Consumer<Path> afterWrite) throws IOException {
        if (!reason.matches("[a-z]+(-[a-z]+)*")) {
            throw new IllegalArgumentException("A backup reason is lower case letters and dashes.");
        }
        String name = "slots-before-" + reason + "-" + BACKUP_STAMP.format(at) + ".json";
        Path target = file(entry.userId(), name);
        if (Files.exists(target)) {
            throw new IOException("A backup with this name exists already.");
        }
        write(target, toJson(entry));
        afterWrite.accept(target);
        Optional<Entry> back = readEntry(entry.userId(), target);
        if (back.isEmpty() || !sameContent(entry, back.get())) {
            Files.deleteIfExists(target);
            throw new IOException("The backup of the key slots could not be verified.");
        }
        return name;
    }

    private static boolean sameContent(Entry a, Entry b) {
        return a.userId().equals(b.userId()) && a.username().equals(b.username())
                && java.util.Arrays.equals(a.salt(), b.salt()) && a.params().equals(b.params()) && a.version() == b.version()
                && a.revision() == b.revision() && a.slots().equals(b.slots());
    }

    /**
     * Forgets the slots of an account (for example after its password changed and the new ones could not be fetched).
     * The chosen vault folder is kept.
     */
    public void forgetSlots(String userId) {
        try {
            Files.deleteIfExists(file(userId, SLOTS_FILE));
        } catch (IOException e) {
            log.warn("The local vault key copy could not be deleted: {}", e.toString());
        }
    }

    // ------------------------------------------------------------------ the chosen folder

    public Optional<Path> folder(String userId) {
        Path file = file(userId, FOLDER_FILE);
        try {
            if (Files.isRegularFile(file)) {
                String text = Files.readString(file, StandardCharsets.UTF_8).trim();
                if (!text.isEmpty()) {
                    return Optional.of(Path.of(text));
                }
            }
        } catch (IOException | RuntimeException e) {
            log.warn("The chosen vault folder could not be read and is ignored: {}", e.toString());
        }
        return Optional.empty();
    }

    public void setFolder(String userId, Path folder) throws IOException {
        write(file(userId, FOLDER_FILE), folder.toAbsolutePath().normalize().toString());
    }

    // ------------------------------------------------------------------ files

    private Path file(String userId, String name) {
        // Only a real UUID becomes part of a path, so an id from anywhere cannot point outside the folder.
        return root.resolve(UUID.fromString(userId).toString()).resolve(name);
    }

    private void write(Path target, String content) throws IOException {
        Path directory = target.getParent();
        Files.createDirectories(directory);
        Path temp = Files.createTempFile(directory, ".vault-", ".tmp");
        try {
            Files.writeString(temp, content, StandardCharsets.UTF_8);
            try {
                Files.setPosixFilePermissions(temp, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException ignored) {
                // Not a POSIX file system (Windows): the user profile's own permissions apply.
            }
            try {
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }
}
