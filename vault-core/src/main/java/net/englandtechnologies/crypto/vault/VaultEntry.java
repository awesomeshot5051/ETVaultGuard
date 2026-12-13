package net.englandtechnologies.crypto.vault;

import java.util.Objects;
import java.util.UUID;

/**
 * One file or folder in the vault's tree. The whole tree is kept in one encrypted index ({@link VaultIndex}), so
 * names, folders, sizes and dates are never visible on disk: a file's content sits in a container with a random
 * name, and this record says what it is called and where it is.
 *
 * <p>Deleting an item only stamps {@code trashedAtMillis}; its place in the tree is kept, so restoring it needs
 * nothing more. Items inside a trashed folder are not stamped themselves: they are in the trash because their
 * folder is.</p>
 *
 * @param id             this entry's id (stable across renames and moves)
 * @param type           file or folder
 * @param parentId       the folder it is in, or {@link #ROOT} for the top level
 * @param name           the name (1 to {@value FileMetadata#MAX_NAME_BYTES} bytes of UTF-8). Rules about which
 *                       characters are allowed belong to the store, not to the file format
 * @param contentId      for a file, the id of the container that holds its content. For a folder, {@link #NONE}
 * @param size           for a file, its size in bytes. For a folder, 0
 * @param modifiedMillis last modified time, epoch milliseconds
 * @param mimeType       best guess of the content type, or empty
 * @param trashedAtMillis when it was deleted (epoch milliseconds), or 0 if it is not in the trash
 */
public record VaultEntry(UUID id, Type type, UUID parentId, String name, UUID contentId, long size, long modifiedMillis,
                         String mimeType, long trashedAtMillis) {

    /** The parent of everything at the top level. It is not an entry itself. */
    public static final UUID ROOT = new UUID(0L, 0L);
    /** The content id of a folder, which has no container. */
    public static final UUID NONE = new UUID(0L, 0L);

    public enum Type {
        FILE(1), FOLDER(2);

        private final int code;

        Type(int code) {
            this.code = code;
        }

        int code() {
            return code;
        }

        static Type fromCode(int code) {
            for (Type type : values()) {
                if (type.code == code) {
                    return type;
                }
            }
            throw new VaultException(VaultException.Kind.MALFORMED, "The vault index has an unknown kind of entry.");
        }
    }

    public VaultEntry {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(parentId, "parentId");
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(contentId, "contentId");
        Objects.requireNonNull(mimeType, "mimeType");
        if (size < 0 || trashedAtMillis < 0) {
            throw new IllegalArgumentException("size and trashedAtMillis must not be negative");
        }
        if (id.equals(ROOT)) {
            throw new IllegalArgumentException("An entry cannot use the root id.");
        }
    }

    public boolean isFolder() {
        return type == Type.FOLDER;
    }

    public boolean isTrashed() {
        return trashedAtMillis > 0;
    }

    /**
     * @return a new folder
     */
    public static VaultEntry folder(UUID id, UUID parentId, String name, long nowMillis) {
        return new VaultEntry(id, Type.FOLDER, parentId, name, NONE, 0, nowMillis, "", 0);
    }

    /**
     * @return a new file entry that points at a container
     */
    public static VaultEntry file(UUID id, UUID parentId, String name, UUID contentId, long size, long modifiedMillis,
                                  String mimeType) {
        return new VaultEntry(id, Type.FILE, parentId, name, contentId, size, modifiedMillis, mimeType, 0);
    }

    public VaultEntry withName(String newName) {
        return new VaultEntry(id, type, parentId, newName, contentId, size, modifiedMillis, mimeType, trashedAtMillis);
    }

    public VaultEntry withParent(UUID newParent) {
        return new VaultEntry(id, type, newParent, name, contentId, size, modifiedMillis, mimeType, trashedAtMillis);
    }

    public VaultEntry withContent(UUID newContent, long newSize, long newModified, String newMime) {
        return new VaultEntry(id, type, parentId, name, newContent, newSize, newModified, newMime, trashedAtMillis);
    }

    public VaultEntry withTrashedAt(long when) {
        return new VaultEntry(id, type, parentId, name, contentId, size, modifiedMillis, mimeType, when);
    }
}
