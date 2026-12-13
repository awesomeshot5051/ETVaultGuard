package net.englandtechnologies.vaultApp.vault;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;

/**
 * Names and paths for files that leave the vault. A name inside the vault can be anything the person typed, so
 * before it becomes a name on a real file system it is cleaned, and a name that is already taken is never replaced.
 */
public final class PathNames {

    private PathNames() {
    }

    /**
     * Replaces what Windows cannot store in a name (control characters and {@code < > : " | ? *}) and drops trailing
     * dots and spaces, so a file added on one system can be restored on any other. Never returns an empty name.
     */
    public static String cleanName(String name) {
        String cleaned = name.replaceAll("[\\u0000-\\u001f<>:\"|?*]", "_").replaceAll("[. ]+$", "");
        return cleaned.isEmpty() ? "_" : cleaned;
    }

    /**
     * @return {@code wanted}, or the same name with " (1)", " (2)" and so on before the extension, whichever does not
     * exist yet. Nothing is created.
     */
    public static Path uniqueTarget(Path wanted) {
        if (!Files.exists(wanted, LinkOption.NOFOLLOW_LINKS)) {
            return wanted;
        }
        String name = wanted.getFileName().toString();
        int dot = name.lastIndexOf('.');
        String stem = dot > 0 ? name.substring(0, dot) : name;
        String extension = dot > 0 ? name.substring(dot) : "";
        for (int i = 1; i < 10_000; i++) {
            Path candidate = wanted.resolveSibling(stem + " (" + i + ")" + extension);
            if (!Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)) {
                return candidate;
            }
        }
        throw new IllegalArgumentException("Too many files with the same name.");
    }

    /**
     * Splits "report.final.pdf" into "report.final" and ".pdf". A leading dot (".bashrc") is not an extension.
     */
    static String[] split(String name) {
        int dot = name.lastIndexOf('.');
        return dot > 0 ? new String[]{name.substring(0, dot), name.substring(dot)} : new String[]{name, ""};
    }
}
