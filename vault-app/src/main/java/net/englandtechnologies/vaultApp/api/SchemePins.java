package net.englandtechnologies.vaultApp.api;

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
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Which login scheme each account on this computer has moved to, kept in {@code scheme-pins.json} next to
 * {@code kdf-pins.json}. It is what stops a server (or something in front of it) from pushing an account back to the old
 * login, which would make the client send the replayable auth key again.
 *
 * <ul>
 * <li>{@link State#V2_PENDING}: this computer registered the account's v2 key. Password proofs for sensitive changes are
 * already v2 proofs, because the server refuses auth keys for the account from this moment. The old login is still
 * allowed as a fallback, because v2 has not signed in yet.</li>
 * <li>{@link State#V2}: this computer signed in with v2. From then on the old login is <b>never</b> used for the account
 * unless the person asks for it explicitly ({@link #forget}).</li>
 * </ul>
 *
 * <p>A pin only goes up. The first contact with an account on a new computer has no pin, which is the same limit as the
 * password-protection settings floor: a hostile server can claim an account is still on the old login. A file that cannot
 * be read is treated as empty (and logged), so a damaged file cannot lock anyone out; it also means that case has no pin.
 * It is a plain file and does not protect against someone who can edit files on this computer.</p>
 */
public final class SchemePins {

    private static final Logger log = LoggerFactory.getLogger(SchemePins.class);

    public enum State {
        V2_PENDING, V2;

        boolean atLeast(State other) {
            return ordinal() >= other.ordinal();
        }
    }

    private final Path file;
    private final String serverUrl;
    private final Map<String, State> memory = new ConcurrentHashMap<>();
    private final JsonMapper mapper = JsonMapper.builder().build();
    private boolean loaded;

    private SchemePins(Path file, String serverUrl) {
        this.file = file;
        this.serverUrl = serverUrl;
    }

    /** Pins that live only as long as the program (what tests and a client built without configuration use). */
    public static SchemePins inMemory() {
        return new SchemePins(null, "");
    }

    /**
     * @param file      where the pins are kept (created when the first one is saved)
     * @param serverUrl the server the pins belong to
     */
    public static SchemePins inFile(Path file, String serverUrl) {
        return new SchemePins(file, serverUrl);
    }

    public synchronized Optional<State> get(String username) {
        load();
        return Optional.ofNullable(memory.get(KdfPins.key(serverUrl, username)));
    }

    /** @return true if the account has moved to v2 (pending or signed in): proofs of the password are v2 proofs */
    public boolean isV2(String username) {
        return get(username).isPresent();
    }

    /** @return true if the old login must not be used for this account */
    public boolean forbidsV1(String username) {
        return get(username).filter(s -> s == State.V2).isPresent();
    }

    /** Raises the pin to at least {@code state}. A pin never goes down here. */
    public synchronized void raise(String username, State state) {
        load();
        String key = KdfPins.key(serverUrl, username);
        State current = memory.get(key);
        if (current == null || !current.atLeast(state)) {
            memory.put(key, state);
            save();
        }
    }

    /**
     * The person's explicit decision to use the old login for this account again (for example after the server was
     * rolled back). Never called by anything but a user action.
     */
    public synchronized void forget(String username) {
        load();
        memory.remove(KdfPins.key(serverUrl, username));
        save();
    }

    // ------------------------------------------------------------------ the file

    private void load() {
        if (loaded) {
            return;
        }
        loaded = true;
        if (file == null || !Files.isRegularFile(file)) {
            return;
        }
        try {
            JsonNode root = mapper.readTree(Files.readString(file, StandardCharsets.UTF_8));
            for (Map.Entry<String, JsonNode> e : root.path("accounts").properties()) {
                memory.put(e.getKey(), State.valueOf(e.getValue().asString()));
            }
        } catch (IOException | RuntimeException e) {
            memory.clear();
            log.warn("The saved login scheme settings could not be read and are ignored: {}", e.toString());
        }
    }

    private void save() {
        if (file == null) {
            return;
        }
        ObjectNode root = mapper.createObjectNode().put("format", 1);
        ObjectNode accounts = root.putObject("accounts");
        memory.forEach((k, v) -> accounts.put(k, v.name()));
        try {
            Path directory = file.toAbsolutePath().getParent();
            Files.createDirectories(directory);
            Path temp = Files.createTempFile(directory, ".scheme-pins-", ".tmp");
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
            // The pin still holds for this run (it is in memory). It will not survive a restart.
            log.warn("The login scheme settings could not be saved: {}", e.toString());
        }
    }
}
