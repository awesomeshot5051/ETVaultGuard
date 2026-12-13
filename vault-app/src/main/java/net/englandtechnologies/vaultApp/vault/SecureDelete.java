package net.englandtechnologies.vaultApp.vault;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

/**
 * Overwrites a file once with random bytes, flushes it, and deletes it.
 *
 * <p><b>This is best effort, and the program says so.</b> Overwriting a file's blocks does not reliably erase it on
 * SSDs (wear leveling keeps old blocks), on journaling file systems, or on copy-on-write file systems such as btrfs
 * and APFS, and not at all for copies in backups or cloud sync. Several passes add nothing on modern drives, so there
 * is one. Full-disk encryption is the real protection for data that was ever stored in plaintext. What this does
 * buy is that an ordinary undelete tool or a casual look at the disk finds nothing.</p>
 *
 * <p>Links are never followed: a link is deleted, never the thing it points at, and never overwritten through.</p>
 */
public final class SecureDelete {

    private static final SecureRandom RANDOM = new SecureRandom();

    private SecureDelete() {
    }

    /**
     * What happened to a set of originals.
     *
     * @param deleted files deleted (counting every file inside a folder)
     * @param failed  names that could not be deleted
     * @param refused names that were not touched on purpose (links, and anything that is, holds or sits inside a
     *                protected folder such as the vault)
     */
    public record Result(int deleted, List<String> failed, List<String> refused) {
    }

    /**
     * Overwrites a regular file once and deletes it.
     *
     * @return true if the file is gone. If the overwrite failed the delete is still tried, because a file left in
     * plaintext is worse than one that was merely deleted.
     */
    public static boolean overwriteAndDelete(Path file) {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        try (RandomAccessFile raf = new RandomAccessFile(file.toFile(), "rws")) {
            long left = raf.length();
            byte[] buffer = new byte[64 * 1024];
            raf.seek(0);
            while (left > 0) {
                int n = (int) Math.min(buffer.length, left);
                RANDOM.nextBytes(buffer);
                raf.write(buffer, 0, n);
                left -= n;
            }
            raf.getFD().sync();
        } catch (IOException ignored) {
            // Fall through to the delete.
        }
        try {
            Files.delete(file);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * Overwrites and deletes every file in a folder, then the folders. Links inside are deleted, not followed.
     *
     * @return true if nothing is left
     */
    public static boolean deleteTree(Path root) {
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) {
            return true;
        }
        boolean all = true;
        if (Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            List<Path> children = new ArrayList<>();
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(root)) {
                stream.forEach(children::add);
            } catch (IOException e) {
                all = false;
            }
            for (Path child : children) {
                all &= deleteTree(child);
            }
            try {
                Files.delete(root);
            } catch (IOException e) {
                all = false;
            }
            return all;
        }
        if (Files.isSymbolicLink(root)) {
            try {
                Files.delete(root);
                return true;
            } catch (IOException e) {
                return false;
            }
        }
        return overwriteAndDelete(root);
    }

    /**
     * Deletes the plaintext originals of files that were just encrypted. Anything that is a link is left alone, and so
     * is anything that is, contains, or sits inside one of the protected folders: choosing the home folder must never
     * delete the vault that is inside it.
     *
     * @param originals        what the person picked
     * @param protectedFolders folders that must never be touched (the vault folder, the scratch folder)
     */
    public static Result deleteOriginals(List<Path> originals, List<Path> protectedFolders) {
        int deleted = 0;
        List<String> failed = new ArrayList<>();
        List<String> refused = new ArrayList<>();
        List<Path> guards = new ArrayList<>();
        for (Path p : protectedFolders) {
            guards.add(real(p));
        }
        for (Path original : originals) {
            String name = original.getFileName() == null ? original.toString() : original.getFileName().toString();
            if (Files.isSymbolicLink(original) || !Files.exists(original, LinkOption.NOFOLLOW_LINKS)) {
                refused.add(name);
                continue;
            }
            Path resolved = real(original);
            boolean unsafe = false;
            for (Path guard : guards) {
                if (resolved.startsWith(guard) || guard.startsWith(resolved)) {
                    unsafe = true;
                }
            }
            if (unsafe) {
                refused.add(name);
                continue;
            }
            int before = countFiles(original);
            if (deleteTree(original)) {
                deleted += before;
            } else {
                failed.add(name);
                deleted += before - countFiles(original);
            }
        }
        return new Result(deleted, failed, refused);
    }

    private static Path real(Path p) {
        try {
            return p.toRealPath();
        } catch (IOException e) {
            return p.toAbsolutePath().normalize();
        }
    }

    private static int countFiles(Path p) {
        if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
            return 1;
        }
        if (!Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) {
            return 0;
        }
        int count = 0;
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(p)) {
            for (Path child : stream) {
                count += countFiles(child);
            }
        } catch (IOException ignored) {
            // Counted as far as it could be read.
        }
        return count;
    }
}
