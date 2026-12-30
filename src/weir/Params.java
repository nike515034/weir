package weir;

import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Finds the inputs of a request with their byte ranges, so a single value can be changed without touching the rest. */
final class Params {
    enum Kind { QUERY, COOKIE, FORM, JSON, HEADER }
    /** start and end delimit the raw value; quoted marks a JSON string, whose quotes lie outside the range. */
    record Param(Kind kind, String name, String value, int start, int end, boolean quoted) { }

    static List<Param> parse(byte[] msg, boolean response) {
        List<Param> out = new ArrayList<>();
        String s = new String(msg, StandardCharsets.ISO_8859_1);
        int bodyAt = Http.headEnd(msg), line = s.indexOf('\n');
        if (line < 0) return out;
        if (!response) {
            int a = s.indexOf(' ') + 1, b = s.indexOf(' ', a), q = s.indexOf('?', a);
            if (b < 0 || b > line) b = line;
            if (a > 0 && q > 0 && q < b) pairs(out, Kind.QUERY, s, q + 1, b, '&');
        }
        List<Param> heads = new ArrayList<>();
        for (int p = line + 1; p < bodyAt; ) {
            int e = s.indexOf('\n', p);
            if (e < 0) e = bodyAt;
            int end = e > p && s.charAt(e - 1) == '\r' ? e - 1 : e, c = s.indexOf(':', p);
            if (c > p && c < end) {
                int v = c + 1;
                while (v < end && s.charAt(v) == ' ') v++;
                String name = s.substring(p, c).trim();
                if (!response && name.equalsIgnoreCase("Cookie")) pairs(out, Kind.COOKIE, s, v, end, ';');
                else heads.add(new Param(Kind.HEADER, name, utf8(s.substring(v, end)), v, end, false));
            }
            p = e + 1;
        }
        if (!response && bodyAt < s.length()) {
            Http.Head h = Http.Head.parse(msg);
            char f = first(s, bodyAt);
            if (f == '{' || f == '[') {
                List<Param> js = new ArrayList<>();
                try { new Json(s, bodyAt, js).value("", 0); out.addAll(js); } catch (RuntimeException e) { out.addAll(js); } // keep what parsed
            } else if (h.has("Content-Type", "x-www-form-urlencoded")) pairs(out, Kind.FORM, s, bodyAt, s.length(), '&');
        }
        out.addAll(heads);
        return out;
    }
    private static char first(String s, int i) {
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
        return i < s.length() ? s.charAt(i) : 0;
    }
    private static void pairs(List<Param> out, Kind k, String s, int from, int to, char sep) {
        while (from < to) {
            int e = s.indexOf(sep, from);
            if (e < 0 || e > to) e = to;
            int n = from;
            while (n < e && s.charAt(n) == ' ') n++;
            int q = s.indexOf('=', n);
            if (e > n) {
                boolean has = q >= 0 && q < e;
                int v = has ? q + 1 : e;
                String name = s.substring(n, has ? q : e), val = s.substring(v, e);
                out.add(new Param(k, k == Kind.COOKIE ? name : url(name), k == Kind.COOKIE ? utf8(val) : url(val), v, e, false));
            }
            from = e + 1;
        }
    }
    static String url(String s) {
        try { return URLDecoder.decode(s, StandardCharsets.UTF_8); } catch (IllegalArgumentException e) { return s; }
    }
    private static String utf8(String latin) {
        String u = TextCodec.strictUtf8(latin.getBytes(StandardCharsets.ISO_8859_1));
        return u != null ? u : latin;
    }

    /** Returns the message with one value replaced, encoded as its position requires. */
    static byte[] replace(byte[] msg, Param p, String value) {
        String enc = switch (p.kind) {
            case QUERY, FORM -> URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
            case JSON -> p.quoted ? quote(value) : value;
            default -> value.replaceAll("[\r\n]", "");
        };
        byte[] v = enc.getBytes(StandardCharsets.UTF_8);
        byte[] r = Http.join(Http.join(Arrays.copyOf(msg, p.start), v), Arrays.copyOfRange(msg, p.end, msg.length));
        return p.kind == Kind.FORM || p.kind == Kind.JSON ? Http.fixContentLength(r) : r;
    }
    static String quote(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray())
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> { if (c < 32) b.append(String.format("\\u%04x", (int) c)); else b.append(c); }
            }
        return b.toString();
    }

    /** Just enough JSON to locate leaf values. */
    private static final class Json {
        final String s;
        final List<Param> out;
        int i;
        Json(String s, int at, List<Param> out) { this.s = s; i = at; this.out = out; }
        void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }
        void need(char c) { ws(); if (s.charAt(i) != c) throw new IllegalArgumentException(); i++; }
        void value(String path, int depth) {
            if (depth > 60 || out.size() > 2000) throw new IllegalArgumentException();
            ws();
            char c = s.charAt(i);
            if (c == '{') {
                i++;
                ws();
                if (s.charAt(i) == '}') { i++; return; }
                while (true) {
                    ws();
                    int a = i;
                    string();
                    String k = unquote(s.substring(a + 1, i - 1));
                    need(':');
                    value(path.isEmpty() ? k : path + "." + k, depth + 1);
                    ws();
                    if (s.charAt(i++) != ',') return;
                }
            } else if (c == '[') {
                i++;
                ws();
                if (s.charAt(i) == ']') { i++; return; }
                for (int n = 0; ; n++) {
                    value(path + "[" + n + "]", depth + 1);
                    ws();
                    if (s.charAt(i++) != ',') return;
                }
            } else if (c == '"') {
                int a = i;
                string();
                out.add(new Param(Kind.JSON, path, unquote(s.substring(a + 1, i - 1)), a + 1, i - 1, true));
            } else {
                int a = i;
                while (i < s.length() && ",]} \t\r\n".indexOf(s.charAt(i)) < 0) i++;
                if (i == a) throw new IllegalArgumentException();
                out.add(new Param(Kind.JSON, path, s.substring(a, i), a, i, false));
            }
        }
        void string() {
            if (s.charAt(i) != '"') throw new IllegalArgumentException();
            for (i++; s.charAt(i) != '"'; i++) if (s.charAt(i) == '\\') i++;
            i++;
        }
        static String unquote(String x) {
            x = utf8(x);
            if (x.indexOf('\\') < 0) return x;
            StringBuilder b = new StringBuilder();
            for (int k = 0; k < x.length(); k++) {
                char c = x.charAt(k);
                if (c != '\\' || k + 1 >= x.length()) { b.append(c); continue; }
                c = x.charAt(++k);
                switch (c) {
                    case 'n' -> b.append('\n');
                    case 'r' -> b.append('\r');
                    case 't' -> b.append('\t');
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case 'u' -> {
                        if (k + 4 < x.length()) { b.append((char) Integer.parseInt(x.substring(k + 1, k + 5), 16)); k += 4; }
                    }
                    default -> b.append(c);
                }
            }
            return b.toString();
        }
    }
}
