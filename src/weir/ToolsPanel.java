package weir;

import java.awt.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.List;
import java.util.regex.*;
import javax.swing.*;
import javax.swing.text.*;

/** Encoder/decoder and text comparison. */
final class ToolsPanel {
    static String hash(String alg, byte[] d) {
        try { return HexFormatLite.hex(MessageDigest.getInstance(alg).digest(d)); }
        catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    static final class HexFormatLite { // java.util.HexFormat needs Java 17
        static String hex(byte[] d) {
            StringBuilder b = new StringBuilder(d.length * 2);
            for (byte x : d) b.append(Character.forDigit(x >> 4 & 15, 16)).append(Character.forDigit(x & 15, 16));
            return b.toString();
        }
        static byte[] parse(String s) {
            s = s.replaceAll("(?i)0x|\\\\x|[\\s:,]", "");
            if (s.length() % 2 != 0) throw new IllegalArgumentException("Hex length must be even");
            byte[] r = new byte[s.length() / 2];
            for (int i = 0; i < r.length; i++) {
                int a = Character.digit(s.charAt(2 * i), 16), b = Character.digit(s.charAt(2 * i + 1), 16);
                if (a < 0 || b < 0) throw new IllegalArgumentException("Not valid hex");
                r[i] = (byte) (a << 4 | b);
            }
            return r;
        }
    }

    /** Decoded binary is shown as Latin-1 text, and encoders treat such text the same way, so chained steps stay lossless. */
    static String convert(String op, String s) {
        byte[] in = s.getBytes(StandardCharsets.UTF_8);
        return switch (op) {
            case "URL encode" -> URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
            case "URL encode all" -> HexFormatLite.hex(in).replaceAll("(..)", "%$1").toUpperCase(Locale.ROOT);
            case "URL decode" -> URLDecoder.decode(s, StandardCharsets.UTF_8);
            case "Base64 encode" -> Base64.getEncoder().encodeToString(in);
            case "Base64 decode" -> text(base64(s));
            case "Hex encode" -> HexFormatLite.hex(in);
            case "Hex decode" -> text(HexFormatLite.parse(s));
            case "HTML encode" -> s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
            case "HTML decode" -> html(s);
            case "Unicode encode" -> {
                StringBuilder b = new StringBuilder();
                for (char c : s.toCharArray()) b.append(String.format("\\u%04x", (int) c));
                yield b.toString();
            }
            case "Unicode decode" -> Pattern.compile("\\\\u([0-9a-fA-F]{4})").matcher(s)
                    .replaceAll(m -> Matcher.quoteReplacement(String.valueOf((char) Integer.parseInt(m.group(1), 16))));
            case "JWT decode" -> {
                String[] p = s.trim().replaceFirst("(?i)^bearer\\s+", "").split("\\.");
                if (p.length < 2) throw new IllegalArgumentException("Not a JWT");
                yield MessageView.json(text(base64(p[0]))) + "\n\n" + MessageView.json(text(base64(p[1]))) + "\n\nSignature: " + (p.length > 2 ? p[2] : "none") + " (not verified)";
            }
            case "JSON format" -> MessageView.json(s);
            default -> hash(op, in);
        };
    }
    private static byte[] base64(String s) {
        s = s.replaceAll("\\s", "").replace('-', '+').replace('_', '/').replaceAll("=+$", "");
        return Base64.getDecoder().decode(s);
    }
    private static String text(byte[] b) { String s = TextCodec.strictUtf8(b); return s != null ? s : new String(b, StandardCharsets.ISO_8859_1); }
    private static String html(String s) {
        s = Pattern.compile("&#(x[0-9a-fA-F]{1,6}|[0-9]{1,7});").matcher(s).replaceAll(m -> {
            String g = m.group(1);
            int c = g.startsWith("x") ? Integer.parseInt(g.substring(1), 16) : Integer.parseInt(g);
            return Matcher.quoteReplacement(Character.isValidCodePoint(c) ? new String(Character.toChars(c)) : m.group());
        });
        return s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&nbsp;", " ").replace("&amp;", "&");
    }
    private static JTextArea area() {
        JTextArea a = new JTextArea();
        a.setFont(Ui.mono());
        a.setLineWrap(true);
        a.setMargin(new Insets(6, 8, 6, 8));
        return a;
    }

    static final class Codec extends JPanel {
        private final JTextArea in = area(), out = area();
        void input(String s) { in.setText(s); in.setCaretPosition(0); out.setText(""); }
        Codec() {
            super(new BorderLayout());
            JLabel info = new JLabel(" ");
            JPanel ops = new JPanel(new GridLayout(0, 1, 4, 4));
            ops.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
            for (String op : List.of("URL decode", "URL encode", "URL encode all", "Base64 decode", "Base64 encode", "Hex decode", "Hex encode", "HTML decode", "HTML encode",
                    "Unicode decode", "Unicode encode", "JWT decode", "JSON format", "MD5", "SHA-1", "SHA-256", "SHA-512"))
                ops.add(Ui.button(op, () -> {
                    try { out.setText(convert(op, in.getText())); info.setText(op); }
                    catch (RuntimeException e) { info.setText(op + " failed: " + e.getMessage()); }
                }));
            JPanel side = new JPanel(new BorderLayout());
            side.add(ops, BorderLayout.NORTH);
            add(Ui.row(Ui.button("↑ Use result as input", () -> { in.setText(out.getText()); out.setText(""); }), Ui.button("Copy result", () -> Ui.copy(out.getText())), info), BorderLayout.NORTH);
            add(Ui.split(JSplitPane.VERTICAL_SPLIT, new JScrollPane(in), new JScrollPane(out), 0.5));
            JScrollPane sp = new JScrollPane(side);
            sp.setBorder(BorderFactory.createEmptyBorder());
            add(sp, BorderLayout.EAST);
        }
    }

    static final class Diff extends JPanel {
        private static final int MAX = 4000;
        private final JTextArea a = area(), b = area();
        private final JLabel info = new JLabel("Paste two texts, or send them from the Traffic table");
        private boolean second;
        Diff() {
            super(new BorderLayout());
            add(Ui.row(Ui.button("Compare", this::run), Ui.button("Clear", () -> { a.setText(""); b.setText(""); second = false; }), info), BorderLayout.NORTH);
            add(Ui.split(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(a), new JScrollPane(b), 0.5));
        }
        void push(String s) {
            (second ? b : a).setText(s);
            (second ? b : a).setCaretPosition(0);
            second = !second;
            if (!a.getText().isEmpty() && !b.getText().isEmpty()) run();
        }
        private void run() {
            String[] x = a.getText().split("\n", -1), y = b.getText().split("\n", -1);
            a.getHighlighter().removeAllHighlights();
            b.getHighlighter().removeAllHighlights();
            if (x.length > MAX || y.length > MAX) { info.setText("More than " + MAX + " lines, too long to compare"); return; }
            boolean[][] same = common(x, y);
            info.setText("Different lines: A " + mark(a, x, same[0], new Color(0x80D9534F, true)) + ", B " + mark(b, y, same[1], new Color(0x8012917F, true)) + "");
        }
        static boolean[][] common(String[] x, String[] y) {
            int[][] l = new int[x.length + 1][y.length + 1];
            for (int i = x.length - 1; i >= 0; i--)
                for (int j = y.length - 1; j >= 0; j--) l[i][j] = x[i].equals(y[j]) ? l[i + 1][j + 1] + 1 : Math.max(l[i + 1][j], l[i][j + 1]);
            boolean[] p = new boolean[x.length], q = new boolean[y.length];
            for (int i = 0, j = 0; i < x.length && j < y.length; )
                if (x[i].equals(y[j])) { p[i++] = true; q[j++] = true; }
                else if (l[i + 1][j] >= l[i][j + 1]) i++;
                else j++;
            return new boolean[][]{p, q};
        }
        private static int mark(JTextArea t, String[] lines, boolean[] same, Color c) {
            int pos = 0, n = 0;
            var paint = new DefaultHighlighter.DefaultHighlightPainter(c);
            for (int i = 0; i < lines.length; i++) {
                if (!same[i]) {
                    n++;
                    try { t.getHighlighter().addHighlight(pos, Math.min(pos + lines[i].length() + 1, t.getDocument().getLength()), paint); }
                    catch (BadLocationException e) { /* text changed while marking */ }
                }
                pos += lines[i].length() + 1;
            }
            return n;
        }
    }
}
