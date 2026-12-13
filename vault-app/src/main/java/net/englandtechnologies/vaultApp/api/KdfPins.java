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
import java.util.Iterator;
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
 * computer. A file that cannot be read is treated as empty, which falls back to the client's fixed floor.</p>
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
        Map<String, Pin> all = load();
        return Optional.ofNullable(all.get(key));
    }

    public synchronized void put(String key, Pin pin) {
        Map<String, Pin> all = load();
        all.put(key, pin);
        save(all);
    }

    // ------------------------------------------------------------------ the file

    private Map<String, Pin> load() {
        Map<String, Pin> pins = new LinkedHashMap<>();
        if (!Files.isRegularFile(file)) {
            return pins;
        }
        try {
            JsonNode root = mapper.readTree(Files.readString(file, StandardCharsets.UTF_8));
            Iterator<Map.Entry<String, JsonNode>> it = root.path("pins").properties().iterator();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                JsonNode n = e.getValue();
                Pin pin = new Pin(n.path("iterations").asInt(), n.path("memoryKiB").asInt(), n.path("parallelism").asInt(),
                        n.path("version").asInt());
                pin.params(); // validates the ranges
                pins.put(e.getKey(), pin);
            }
        } catch (IOException | RuntimeException e) {
            // Damaged or from somewhere else: behave as if there were no pins. The fixed floor still applies.
            log.warn("The saved password-protection settings could not be read and are ignored: {}", e.toString());
            return new LinkedHashMap<>();
        }
        return pins;
    }

    private void save(Map<String, Pin> pins) {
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
