package net.englandtechnologies.vaultApp.vault;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Tidies what the person ticked in the browse window before it is encrypted.
 */
public final class PathSelection {

    private PathSelection() {
    }

    /**
     * Drops a path that is inside another chosen folder (it is encrypted with that folder already, so adding it as well
     * would add it twice) and a path that is listed twice. The order of what is left is the order given.
     */
    public static List<Path> withoutNested(List<Path> chosen) {
        Set<Path> normal = new LinkedHashSet<>();
        for (Path p : chosen) {
            normal.add(p.toAbsolutePath().normalize());
        }
        List<Path> kept = new ArrayList<>();
        for (Path p : normal) {
            boolean inside = false;
            for (Path other : normal) {
                if (!other.equals(p) && p.startsWith(other)) {
                    inside = true;
                    break;
                }
            }
            if (!inside) {
                kept.add(p);
            }
        }
        return kept;
    }

    /**
     * @return the paths as the real thing they are, so a link pointing into a chosen folder is not mistaken for being
     * inside it (links are skipped by the store either way)
     */
    public static List<Path> real(List<Path> chosen) {
        List<Path> out = new ArrayList<>();
        for (Path p : chosen) {
            try {
                out.add(p.toRealPath(java.nio.file.LinkOption.NOFOLLOW_LINKS));
            } catch (IOException e) {
                out.add(p);
            }
        }
        return out;
    }
}
