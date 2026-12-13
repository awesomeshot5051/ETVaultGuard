package net.englandtechnologies.vaultApp.vault;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

/**
 * Starter text for a new file made in the vault, carried over from the old vault's "Create File". A kind of file with
 * no starter text (a Word document, a picture) is created empty, and the program that opens it fills it in.
 */
public final class FileTemplates {

    /** What a person can choose when making a new file: its extension and what it is. */
    public record Kind(String extension, String label) {
    }

    private FileTemplates() {
    }

    /**
     * @return the kinds the New File dialog offers
     */
    public static List<Kind> kinds() {
        return List.of(
                new Kind(".txt", "Text document"),
                new Kind(".md", "Markdown"),
                new Kind(".html", "Web page"),
                new Kind(".xml", "XML"),
                new Kind(".json", "JSON"),
                new Kind(".java", "Java class"),
                new Kind(".py", "Python script"),
                new Kind(".css", "Style sheet"),
                new Kind(".js", "JavaScript"));
    }

    /**
     * @param fileName the name being created, which decides the kind by its extension (and, for Java, the class name)
     * @return the starter bytes, empty for an unknown kind
     */
    public static byte[] contentFor(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        int dot = fileName.lastIndexOf('.');
        String stem = dot > 0 ? fileName.substring(0, dot) : fileName;
        String text;
        if (lower.endsWith(".html") || lower.endsWith(".htm")) {
            text = """
                    <!DOCTYPE html>
                    <html>
                    <head>
                        <title>New Document</title>
                    </head>
                    <body>
                        <h1>New Document</h1>
                        <p>Start editing here...</p>
                    </body>
                    </html>
                    """;
        } else if (lower.endsWith(".xml")) {
            text = """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <root>
                    </root>
                    """;
        } else if (lower.endsWith(".json")) {
            text = """
                    {
                        "name": "value"
                    }
                    """;
        } else if (lower.endsWith(".java")) {
            String className = stem.replaceAll("[^A-Za-z0-9_$]", "_");
            if (className.isEmpty() || Character.isDigit(className.charAt(0))) {
                className = "_" + className;
            }
            text = "public class " + className + " {\n"
                    + "    public static void main(String[] args) {\n"
                    + "        // Your code here\n"
                    + "    }\n"
                    + "}\n";
        } else if (lower.endsWith(".py")) {
            text = """
                    #!/usr/bin/env python3
                    # -*- coding: utf-8 -*-

                    def main():
                        # Your code here
                        pass


                    if __name__ == '__main__':
                        main()
                    """;
        } else if (lower.endsWith(".css")) {
            text = """
                    /* Stylesheet */

                    body {
                        margin: 0;
                        padding: 0;
                    }
                    """;
        } else if (lower.endsWith(".js")) {
            text = """
                    // JavaScript

                    function main() {
                        // Your code here
                    }

                    main();
                    """;
        } else {
            text = "";
        }
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
