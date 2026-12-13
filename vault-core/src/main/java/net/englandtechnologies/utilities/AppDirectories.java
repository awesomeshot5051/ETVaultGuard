package net.englandtechnologies.utilities;

import java.nio.file.Path;
import java.util.UUID;

/**
 * Where ETVaultGuard keeps everything on this computer: logs, each person's vault, the local key slot copy,
 * downloaded updates and the scratch folder for files being edited in another program. One place, as in the
 * older versions of the program.
 *
 * <p>The folder is {@code <user home>/EnglandTechnologies/ETVaultGuard}. The home folder is resolved by the
 * operating system, so on Linux it is {@code /home/you/...}, on Windows {@code C:\Users\you\...} and on macOS
 * {@code /Users/you/...}.</p>
 *
 * <p>To put it somewhere else, start the program with {@code -Detvg.dataDir=/some/folder} or set the environment
 * variable {@code ETVG_DATA_DIR}. This cannot be a line in {@code config.properties}, because the loggers start
 * before that file is read. {@code logback.xml} honors the same two settings.</p>
 *
 * <p>Nothing here creates a folder. Whoever writes a file creates the folder it goes in.</p>
 */
public final class AppDirectories {

    public static final String PROPERTY = "etvg.dataDir";
    public static final String ENVIRONMENT = "ETVG_DATA_DIR";

    private AppDirectories() {
    }

    /**
     * @return the application data folder
     */
    public static Path root() {
        String configured = System.getProperty(PROPERTY);
        if (configured == null || configured.isBlank()) {
            configured = System.getenv(ENVIRONMENT);
        }
        if (configured != null && !configured.isBlank()) {
            return Path.of(configured.trim()).toAbsolutePath().normalize();
        }
        return Path.of(System.getProperty("user.home"), "EnglandTechnologies", "ETVaultGuard");
    }

    /**
     * @return the folder for the program's log files
     */
    public static Path logs() {
        return root().resolve("logs");
    }

    /**
     * @return the folder that holds one subfolder per account
     */
    public static Path users() {
        return root().resolve("users");
    }

    /**
     * @param accountId the account's id, which must be a UUID (it becomes a folder name, so nothing else is accepted)
     * @return the folder for one account: its key slot copy and, by default, its vault
     * @throws IllegalArgumentException if the id is not a UUID
     */
    public static Path userDir(String accountId) {
        return users().resolve(UUID.fromString(accountId).toString());
    }

    /**
     * @return where a file is decrypted while another program edits it. It holds plaintext, so it is kept apart
     * and wiped when the editing ends.
     */
    public static Path scratch() {
        return root().resolve("scratch");
    }

    /**
     * @return where downloaded installers are kept until they are run
     */
    public static Path updates() {
        return root().resolve("updates");
    }

    /**
     * @return an optional {@code config.properties} that lives with the program's data (the one in the working
     * folder, if there is one, takes precedence)
     */
    public static Path configFile() {
        return root().resolve("config.properties");
    }
}
