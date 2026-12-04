package net.englandtechnologies.vaultApp.files;

import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.AppErrors;
import net.englandtechnologies.vaultApp.ui.Icons;

// Helper record for directory size calculation
public record DirectorySizeInfo(long size, int fileCount) {
}