package net.englandtechnologies.utilities.FileUtilities;

/**
 * Enum representing different file type categories for encryption handling.
 *
 * <p>Used to determine appropriate handling for different file types during
 * encryption and decryption operations.</p>
 */
public enum FileType {
    TEXT,           // Plain text files (.txt, .md, .java, etc.)
    IMAGE,          // Image files (.jpg, .png, etc.)
    PDF,            // PDF documents
    OFFICE_DOCUMENT,// Office documents (.docx, .xlsx, etc.)
    BINARY          // Other binary files
}