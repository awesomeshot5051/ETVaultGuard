package net.englandtechnologies.vaultApp.vault;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The starter text of a new file.
 */
class FileTemplatesTest {

    private static String content(String name) {
        return new String(FileTemplates.contentFor(name), StandardCharsets.UTF_8);
    }

    @Test
    void plainKindsStartEmpty() {
        assertEquals("", content("notes.txt"));
        assertEquals("", content("readme.md"));
        assertEquals(0, FileTemplates.contentFor("budget.xlsx").length, "the program that opens it fills it in");
        assertEquals(0, FileTemplates.contentFor("noextension").length);
    }

    @Test
    void theOldTemplatesAreStillThere() {
        assertTrue(content("page.html").contains("<!DOCTYPE html>"));
        assertTrue(content("data.xml").startsWith("<?xml version=\"1.0\""));
        assertTrue(content("data.json").contains("\"name\": \"value\""));
        assertTrue(content("tool.py").contains("def main():"));
        assertTrue(content("site.css").contains("body {"));
        assertTrue(content("app.js").contains("function main()"));
    }

    @Test
    void theExtensionIsMatchedIgnoringCase() {
        assertTrue(content("PAGE.HTML").contains("<html>"));
        assertTrue(content("Data.Json").contains("\"name\""));
    }

    @Test
    void aJavaClassIsNamedAfterTheFile() {
        assertTrue(content("Greeter.java").startsWith("public class Greeter {"));
        assertTrue(content("my report.java").startsWith("public class my_report {"));
        assertTrue(content("9lives.java").startsWith("public class _9lives {"), "a class name cannot start with a digit");
    }

    @Test
    void everyKindOnOfferHasAnExtensionAndALabel() {
        assertTrue(FileTemplates.kinds().size() >= 9);
        for (FileTemplates.Kind kind : FileTemplates.kinds()) {
            assertTrue(kind.extension().startsWith("."), kind.extension());
            assertTrue(!kind.label().isBlank());
        }
    }
}
