package net.englandtechnologies.vaultApp.update;

/**
 * A release that is newer than the running program.
 *
 * @param tag       the release tag, for example {@code v10.1}
 * @param version   the numbers of the tag, for example {@code 10.1}
 * @param name      the release title
 * @param notes     the release notes (markdown), possibly empty
 * @param required  true if the update must be installed to keep using the program ("Update Required" in the header)
 * @param important the text of the notes' !IMPORTANT! sections, or null
 */
public record ReleaseInfo(String tag, String version, String name, String notes, boolean required, String important) {
}
