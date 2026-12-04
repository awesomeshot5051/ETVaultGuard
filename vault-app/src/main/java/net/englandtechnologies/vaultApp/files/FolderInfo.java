package net.englandtechnologies.vaultApp.files;

import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.AppErrors;
import net.englandtechnologies.vaultApp.ui.Icons;

import java.nio.file.*;

public record FolderInfo(Path path, long sizeBytes, int fileCount, boolean isDirectory) {
}

