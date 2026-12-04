package net.englandtechnologies.vaultApp.ui.update;

import javafx.scene.paint.Color;
import javafx.scene.text.Font;
import javafx.scene.text.FontPosture;
import javafx.scene.text.FontWeight;
import javafx.scene.text.Text;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A very small markdown renderer for release notes (headings, bullets, bold, italic, code, separators),
 * ported from the original update prompt. Text is light on the dark theme.
 */
final class MarkdownText {

    private static final Color TEXT = Color.WHITE;
    private static final Color CODE = Color.web("#9ad1ff");
    private static final Pattern INLINE = Pattern.compile("(\\*\\*|__)(.+?)(\\*\\*|__)|(\\*|_)(.+?)(\\*|_)|`([^`]+)`");

    private MarkdownText() {
    }

    static List<Text> render(String markdown) {
        List<Text> nodes = new ArrayList<>();
        if (markdown == null || markdown.isEmpty()) {
            return nodes;
        }
        String[] lines = markdown.split("\\R");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (line.isEmpty()) {
                nodes.add(text("\n", Font.font(14)));
                continue;
            }
            if (line.matches("---+") || line.matches("\\*\\*\\*+")) {
                nodes.add(text("\n------------------------------------\n", Font.font(14)));
                continue;
            }
            if (line.startsWith("## ")) {
                nodes.add(text(line.substring(3).trim() + "\n", Font.font("System", FontWeight.BOLD, 16)));
                continue;
            }
            if (line.startsWith("# ")) {
                nodes.add(text(line.substring(2).trim() + "\n", Font.font("System", FontWeight.BOLD, 18)));
                continue;
            }
            String prefix = "";
            if (line.startsWith("- ") || line.startsWith("* ")) {
                prefix = "  • ";
                line = line.substring(2);
            }
            nodes.addAll(inline(prefix + line));
            if (i < lines.length - 1) {
                nodes.add(text("\n", Font.font(14)));
            }
        }
        return nodes;
    }

    private static List<Text> inline(String text) {
        List<Text> result = new ArrayList<>();
        Matcher m = INLINE.matcher(text);
        int last = 0;
        while (m.find()) {
            if (m.start() > last) {
                result.add(text(text.substring(last, m.start()), Font.font(14)));
            }
            if (m.group(2) != null) {
                result.add(text(m.group(2), Font.font("System", FontWeight.BOLD, 14)));
            } else if (m.group(5) != null) {
                result.add(text(m.group(5), Font.font("System", FontWeight.NORMAL, FontPosture.ITALIC, 14)));
            } else if (m.group(7) != null) {
                Text code = text(m.group(7), Font.font("Monospaced", 14));
                code.setFill(CODE);
                result.add(code);
            }
            last = m.end();
        }
        if (last < text.length()) {
            result.add(text(text.substring(last), Font.font(14)));
        }
        if (result.isEmpty()) {
            result.add(text(text, Font.font(14)));
        }
        return result;
    }

    private static Text text(String content, Font font) {
        Text t = new Text(content);
        t.setFont(font);
        t.setFill(TEXT);
        return t;
    }
}
