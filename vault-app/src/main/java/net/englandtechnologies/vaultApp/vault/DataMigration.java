package net.englandtechnologies.vaultApp.vault;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Moves what earlier versions of the program put in other places into the one data folder
 * ({@code AppDirectories}). It runs at start-up, never deletes anything it did not move, never overwrites, and does
 * nothing the second time.
 *
 * <ul>
 * <li>12.0 kept each account's key slot copy in {@code <app data>/vault/<account id>.json} and the chosen vault
 * folder in {@code <account id>.folder}. They now live in {@code <app data>/users/<account id>/}.</li>
 * <li>12.0 kept each account's encrypted files in {@code ~/ETVaultGuard Vault/<account id>/}, flat. They are moved
 * into {@code <app data>/users/<account id>/vault/}, where opening the vault shards them into {@code data/} and
 * adopts them under {@code Recovered} (the 12.0 layout had no folder tree, only each file's stored folder).</li>
 * </ul>
 */
public final class DataMigration {

    private static final Logger log = LoggerFactory.getLogger(DataMigration.class);
    private static final Pattern UUID_NAME = Pattern.compile("([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\\.(json|folder)");

    private DataMigration() {
    }

    /**
     * @param appData the program's data folder
     * @return how many files were moved
     */
    public static int run(Path appData) {
        return run(appData, null);
    }

    /**
     * @param appData        the program's data folder
     * @param legacyVaultBase the 12.0 vault folder ({@code ~/ETVaultGuard Vault}), or null to skip it
     * @return how many files were moved
     */
    public static int run(Path appData, Path legacyVaultBase) {
        int moved = moveSlotCopies(appData);
        if (legacyVaultBase != null) {
            moved += moveLegacyContainers(appData, legacyVaultBase);
        }
        return moved;
    }

    /**
     * Moves a file so that the destination is either complete or absent. A plain move between two drives copies and then
     * deletes, and a crash in the middle leaves a short file under the final name, which the next run would take for
     * "already moved". Here the copy goes to a temporary name, is flushed, and is renamed only when whole; the original
     * is deleted last. A crash leaves the original in place and at worst a temporary file, which is replaced next time.
     */
    static void moveWithoutTearing(Path source, Path destination) throws IOException {
        Path part = destination.resolveSibling(destination.getFileName() + ".part");
        Files.deleteIfExists(part);
        try {
            Files.move(source, destination, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            return;
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            // Another drive: copy it carefully.
        }
        Files.copy(source, part, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        try (java.nio.channels.FileChannel ch = java.nio.channels.FileChannel.open(part, java.nio.file.StandardOpenOption.WRITE)) {
            ch.force(true);
        }
        if (Files.size(part) != Files.size(source)) {
            Files.deleteIfExists(part);
            throw new IOException("The copy of " + source.getFileName() + " is not the same size.");
        }
        Files.move(part, destination, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        Files.delete(source);
    }

    private static int moveLegacyContainers(Path appData, Path legacyBase) {
        int moved = 0;
        if (!Files.isDirectory(legacyBase)) {
            return 0;
        }
        try (DirectoryStream<Path> accounts = Files.newDirectoryStream(legacyBase)) {
            for (Path account : accounts) {
                String id;
                try {
                    id = UUID.fromString(account.getFileName().toString()).toString();
                } catch (IllegalArgumentException e) {
                    continue;
                }
                if (!Files.isDirectory(account)) {
                    continue;
                }
                Path target = appData.resolve("users").resolve(id).resolve("vault");
                try (DirectoryStream<Path> files = Files.newDirectoryStream(account, "*.etvg")) {
                    for (Path file : files) {
                        Path destination = target.resolve(file.getFileName());
                        if (!Files.isRegularFile(file) || Files.exists(destination)) {
                            continue;
                        }
                        Files.createDirectories(target);
                        moveWithoutTearing(file, destination);
                        moved++;
                    }
                }
                try {
                    Files.deleteIfExists(account);
                } catch (IOException ignored) {
                    // Something else is in it.
                }
            }
        } catch (IOException | RuntimeException e) {
            log.warn("Moving the 12.0 vault files failed and was skipped: {}", e.toString());
        }
        try {
            Files.deleteIfExists(legacyBase);
        } catch (IOException ignored) {
            // Not empty.
        }
        if (moved > 0) {
            log.info("Moved {} encrypted file(s) from the 12.0 vault folder.", moved);
        }
        return moved;
    }

    private static int moveSlotCopies(Path appData) {
        int moved = 0;
        Path oldFolder = appData.resolve("vault");
        if (!Files.isDirectory(oldFolder)) {
            return 0;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(oldFolder)) {
            for (Path file : stream) {
                var matcher = UUID_NAME.matcher(file.getFileName().toString());
                if (!Files.isRegularFile(file) || !matcher.matches()) {
                    continue;
                }
                String id = UUID.fromString(matcher.group(1)).toString();
                String name = matcher.group(2).equals("json") ? "slots.json" : "vault-location.txt";
                Path target = appData.resolve("users").resolve(id).resolve(name);
                if (Files.exists(target)) {
                    continue; // the new place already has one: keep both, move nothing
                }
                Files.createDirectories(target.getParent());
                Files.move(file, target, StandardCopyOption.ATOMIC_MOVE);
                moved++;
            }
        } catch (IOException | RuntimeException e) {
            log.warn("Moving files from an earlier version failed and was skipped: {}", e.toString());
        }
        try {
            Files.deleteIfExists(oldFolder); // only succeeds when it is empty
        } catch (IOException ignored) {
            // Something else is in there. Leave it.
        }
        if (moved > 0) {
            log.info("Moved {} file(s) from the 12.0 layout into the users folder.", moved);
        }
        return moved;
    }
}
