package net.englandtechnologies.utilities.Detectors;

import net.englandtechnologies.utilities.FileUtilities.FileType;

import java.io.*;
import java.nio.file.*;
import java.util.*;

/**
 * Static utilities for detecting file type categories.
 * Purely non-cryptographic — used by UI and encryption layers.
 */
public final class FileTypeDetector {

    private FileTypeDetector() {
    } // utility class

    // Extension sets
    private static final Set<String> TEXT_EXTENSIONS = Set.of(
            "txt", "md", "java", "py", "js", "html", "css", "xml", "json", "csv",
            "log", "ini", "cfg", "properties", "yml", "yaml", "sql", "sh", "bat"
    );

    private static final Set<String> OFFICE_EXTENSIONS = Set.of(
            "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp"
    );

    private static final Set<String> IMAGE_EXTENSIONS = Set.of(
            "jpg", "jpeg", "png", "gif", "bmp", "tiff", "webp", "svg"
    );

    private static final Set<String> PDF_EXTENSIONS = Set.of("pdf");

    /**
     * Detect file type from filename only (fast path).
     */
    public static FileType detect(String fileName) {
        if (fileName == null || fileName.isBlank()) {
            return FileType.BINARY;
        }
        String ext = getExtension(fileName);
        return detectByExtension(ext);
    }

    /**
     * Detect file type using filename + optional content sample.
     */
    public static FileType detectFileType(String fileName, byte[] contentSample) {
        if (fileName == null || fileName.isBlank()) {
            return FileType.BINARY;
        }

        String ext = getExtension(fileName);
        FileType byExtension = detectByExtension(ext);

        // If extension gives a clear answer, trust it
        if (byExtension != FileType.BINARY) {
            return byExtension;
        }

        // Otherwise fall back to content analysis
        if (contentSample != null && contentSample.length > 0) {
            return detectByContent(contentSample);
        }

        return FileType.BINARY;
    }

    /**
     * Detect file type by reading only the first 1KB of the file (memory efficient).
     */
    public static FileType detect(Path filePath) throws IOException {
        if (filePath == null || !Files.exists(filePath) || !Files.isRegularFile(filePath)) {
            return FileType.BINARY;
        }

        String fileName = filePath.getFileName().toString();
        String ext = getExtension(fileName);
        FileType byExtension = detectByExtension(ext);

        if (byExtension != FileType.BINARY) {
            return byExtension;
        }

        // Sample first 1000 bytes for content-based detection
        byte[] sample = new byte[1000];
        try (InputStream is = Files.newInputStream(filePath)) {
            int bytesRead = is.read(sample);
            if (bytesRead > 0) {
                byte[] actualSample = (bytesRead < sample.length)
                        ? Arrays.copyOf(sample, bytesRead)
                        : sample;
                return detectByContent(actualSample);
            }
        }
        return FileType.BINARY;
    }

    // ==================== Private Helpers ====================

    private static String getExtension(String fileName) {
        int lastDot = fileName.lastIndexOf('.');
        if (lastDot > 0 && lastDot < fileName.length() - 1) {
            return fileName.substring(lastDot + 1).toLowerCase();
        }
        return "";
    }

    private static FileType detectByExtension(String extension) {
        if (extension.isEmpty()) return FileType.BINARY;

        if (TEXT_EXTENSIONS.contains(extension)) return FileType.TEXT;
        if (OFFICE_EXTENSIONS.contains(extension)) return FileType.OFFICE_DOCUMENT;
        if (IMAGE_EXTENSIONS.contains(extension)) return FileType.IMAGE;
        if (PDF_EXTENSIONS.contains(extension)) return FileType.PDF;

        return FileType.BINARY;
    }

    private static FileType detectByContent(byte[] content) {
        if (content.length < 4) {
            return isMostlyText(content) ? FileType.TEXT : FileType.BINARY;
        }

        // Magic number / signature checks (fast)
        if (content[0] == '%' && content[1] == 'P' && content[2] == 'D' && content[3] == 'F') {
            return FileType.PDF;
        }
        if (content[0] == (byte) 0xFF && content[1] == (byte) 0xD8) {
            return FileType.IMAGE; // JPEG
        }
        if (content[0] == (byte) 0x89 && content[1] == 'P' && content[2] == 'N' && content[3] == 'G') {
            return FileType.IMAGE; // PNG
        }
        if (content[0] == 'G' && content[1] == 'I' && content[2] == 'F' && content[3] == '8') {
            return FileType.IMAGE; // GIF
        }
        if (content[0] == 'B' && content[1] == 'M') {
            return FileType.IMAGE; // BMP
        }

        // Text vs Binary heuristic
        if (isMostlyText(content)) {
            return FileType.TEXT;
        }

        return FileType.BINARY;
    }

    /**
     * Heuristic: > 80% printable ASCII characters → likely text.
     */
    private static boolean isMostlyText(byte[] content) {
        int asciiCount = 0;
        int sampleSize = Math.min(content.length, 1000);

        for (int i = 0; i < sampleSize; i++) {
            byte b = content[i];
            if ((b >= 32 && b <= 126) || b == 9 || b == 10 || b == 13) { // printable + tab, LF, CR
                asciiCount++;
            }
        }

        return (double) asciiCount / sampleSize > 0.80;
    }
}