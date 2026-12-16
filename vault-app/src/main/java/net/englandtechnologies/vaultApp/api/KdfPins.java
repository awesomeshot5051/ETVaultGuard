package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.KdfParameters;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.text.Normalizer;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * What password-protection settings each account had the last time this computer signed in to it, kept in
 * {@code kdf-pins.json} in the program's data folder.
 *
 * <p>This is what lets the client notice a server that suddenly asks for weaker settings (a downgrade attack, or an
 * administrator's change). It is keyed by server and account name, because the account's id is not known before sign-in.
 * It is a plain file: it protects against the server and the network, not against someone who can edit files on this
 * computer.</p>
 *
 * <p><b>A file that cannot be read fails closed.</b> It is not treated as empty (that would silently drop every pin and leave only the
 * fixed floor, which a downgrade can sit just above). The pins are marked {@linkplain #damaged() damaged}, and until the person resets
 * them ({@link #reset}) {@link KdfGuard} refuses every sign-in and password change: {@link #requireReadable} throws
 * {@link ApiException.Kind#KDF_PINS_DAMAGED}. The damaged file is not overwritten by anything but that explicit reset. "Cannot be read"
 * includes a file that is empty or cut short, that is not the expected shape, or that holds one impossible number.</p>
 */
public final class KdfPins {

    private static final Logger log = LoggerFactory.getLogger(KdfPins.class);

    /**
     * @param version the parameter-set version
     */
    public record Pin(int iterations, int memoryKiB, int parallelism, int version) {
        public KdfParameters params() {
            return new KdfParameters(iterations, memoryKiB, parallelism);
        }
    }

    private final Path file;
    private final JsonMapper mapper = JsonMapper.builder().build();
    private final Map<String, Pin> memory = new LinkedHashMap<>();
    private boolean loaded;
    private boolean damaged;

    /**
     * @param file where the pins are kept (created when the first one is saved)
     */
    public KdfPins(Path file) {
        this.file = file;
    }

    /**
     * @return the key an account is pinned under: the server's address and the account name as the server normalizes it
     * (Unicode NFKC, trimmed, lower case), so "Bob" and " bob " are one account
     */
    public static String key(String serverUrl, String username) {
        String name = Normalizer.normalize(username.trim(), Normalizer.Form.NFKC).toLowerCase(Locale.ROOT);
        return serverUrl.toLowerCase(Locale.ROOT) + "|" + name;
    }

    public synchronized Optional<Pin> get(String key) {
        load();
        return Optional.ofNullable(memory.get(key));
    }

    /**
     * Keeps a pin for this run, and in the file unless the file is damaged (a damaged file is replaced only by {@link #reset}).
     */
    public synchronized void put(String key, Pin pin) {
        load();
        memory.put(key, pin);
        save();
    }

    /** @return true if the saved file exists but cannot be read, so nothing is known about any account */
    public synchronized boolean damaged() {
        load();
        return damaged;
    }

    /**
     * Called before anything that compares a server's settings with what this computer saw before.
     *
     * @throws ApiException KDF_PINS_DAMAGED while the saved file is unreadable
     */
    public void requireReadable() {
        if (damaged()) {
            throw new ApiException(ApiException.Kind.KDF_PINS_DAMAGED,
                    "The saved record of password-protection settings is damaged. Nothing is derived or sent until it is reset.");
        }
    }

    /**
     * The person's explicit decision to start the record again, after it was found damaged. Every pin is gone, so every account is
     * checked against the fixed floor alone until it next signs in. Writes a new, valid file.
     */
    public synchronized void reset() {
        loaded = true;
        damaged = false;
        memory.clear();
        save();
    }

    // ------------------------------------------------------------------ the file

    private void load() {
        if (loaded) {
            return;
        }
        loaded = true;
        if (!Files.isRegularFile(file)) {
            return; // no file at all is a new computer, not damage
        }
        try {
            JsonNode root = mapper.readTree(Files.readString(file, StandardCharsets.UTF_8));
            // An empty or cut-short file reads as "nothing here", not as an error, so the shape is demanded explicitly.
            if (root == null || !root.isObject() || root.path("format").asInt(-1) != 1 || !root.path("pins").isObject()) {
                throw new IllegalArgumentException("not a pin file");
            }
            Map<String, Pin> read = new LinkedHashMap<>();
            for (Map.Entry<String, JsonNode> e : root.path("pins").properties()) {
                JsonNode n = e.getValue();
                if (!n.path("iterations").isInt() || !n.path("memoryKiB").isInt() || !n.path("parallelism").isInt()
                        || !n.path("version").isInt()) {
                    throw new IllegalArgumentException("a pin is incomplete");
                }
                Pin pin = new Pin(n.path("iterations").asInt(), n.path("memoryKiB").asInt(), n.path("parallelism").asInt(),
                        n.path("version").asInt());
                pin.params(); // validates the ranges
                read.put(e.getKey(), pin);
            }
            memory.putAll(read);
        } catch (IOException | RuntimeException e) {
            memory.clear();
            damaged = true;
            log.warn("The saved password-protection settings could not be read: {}. Sign-in is refused until they are reset.", e.toString());
        }
    }

    private void save() {
        if (damaged) {
            return; // a damaged file is replaced only by an explicit reset, never by a pin that happens to be raised
        }
        Map<String, Pin> pins = memory;
        ObjectNode root = mapper.createObjectNode().put("format", 1);
        ObjectNode all = root.putObject("pins");
        for (Map.Entry<String, Pin> e : pins.entrySet()) {
            all.putObject(e.getKey()).put("iterations", e.getValue().iterations()).put("memoryKiB", e.getValue().memoryKiB())
                    .put("parallelism", e.getValue().parallelism()).put("version", e.getValue().version());
        }
        try {
            Path directory = file.toAbsolutePath().getParent();
            Files.createDirectories(directory);
            Path temp = Files.createTempFile(directory, ".kdf-pins-", ".tmp");
            try {
                Files.writeString(temp, mapper.writeValueAsString(root), StandardCharsets.UTF_8);
                try {
                    Files.setPosixFilePermissions(temp, PosixFilePermissions.fromString("rw-------"));
                } catch (UnsupportedOperationException ignored) {
                    // Not a POSIX file system.
                }
                try {
                    Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
                }
            } finally {
                Files.deleteIfExists(temp);
            }
        } catch (IOException e) {
            // Not being able to remember is not a reason to refuse to work: the floor still protects.
            log.warn("The password-protection settings could not be saved: {}", e.toString());
        }
    }
}
