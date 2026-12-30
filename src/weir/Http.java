package weir;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.*;

/** HTTP/1.x parsing helpers that keep header order, case and bytes intact. */
final class Http {
    static final int MAX_HEAD = 1 << 20;
    static final long MAX_BUFFER = 200L << 20;

    enum Framing { NONE, LENGTH, CHUNKED, CLOSE }

    static final class Head {
        String start;
        final List<String> lines = new ArrayList<>();

        static Head parse(byte[] raw) {
            Head h = new Head();
            String[] parts = new String(raw, 0, headEnd(raw), StandardCharsets.ISO_8859_1).split("\r?\n");
            h.start = parts.length > 0 ? parts[0] : "";
            for (int i = 1; i < parts.length; i++) if (!parts[i].isEmpty()) h.lines.add(parts[i]);
            return h;
        }
        private static boolean is(String line, String name) {
            int c = line.indexOf(':');
            return c >= 0 && line.substring(0, c).trim().equalsIgnoreCase(name);
        }
        String get(String name) {
            for (String l : lines) if (is(l, name)) return l.substring(l.indexOf(':') + 1).trim();
            return null;
        }
        boolean has(String name, String token) {
            for (String l : lines)
                if (is(l, name) && l.substring(l.indexOf(':') + 1).toLowerCase(Locale.ROOT).contains(token)) return true;
            return false;
        }
        void remove(String name) { lines.removeIf(l -> is(l, name)); }
        void set(String name, String value) {
            for (int i = 0; i < lines.size(); i++)
                if (is(lines.get(i), name)) {
                    String key = lines.get(i).substring(0, lines.get(i).indexOf(':'));
                    int at = i;
                    remove(name);
                    lines.add(Math.min(at, lines.size()), key + ": " + value);
                    return;
                }
            lines.add(name + ": " + value);
        }
        String part(int i) {
            String[] p = start.split(" ", 3);
            return i < p.length ? p[i] : "";
        }
        int status() {
            try { return Integer.parseInt(part(1).trim()); } catch (NumberFormatException e) { return 0; }
        }
        byte[] bytes() {
            StringBuilder b = new StringBuilder(start).append("\r\n");
            for (String l : lines) b.append(l).append("\r\n");
            return b.append("\r\n").toString().getBytes(StandardCharsets.ISO_8859_1);
        }
    }

    /** Offset of the first body byte. */
    static int headEnd(byte[] d) {
        for (int i = 0; i < d.length; i++) {
            if (d[i] != '\n') continue;
            if (i + 1 < d.length && d[i + 1] == '\n') return i + 2;
            if (i + 2 < d.length && d[i + 1] == '\r' && d[i + 2] == '\n') return i + 3;
        }
        return d.length;
    }
    static byte[] body(byte[] d) { return Arrays.copyOfRange(d, headEnd(d), d.length); }
    static byte[] join(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    /** Reads up to and including the blank line; null on a clean EOF before any byte. */
    static byte[] readHead(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream(1024);
        int c, prev = 0, prev2 = 0;
        while ((c = in.read()) >= 0) {
            if (b.size() == 0 && (c == '\r' || c == '\n')) continue;
            b.write(c);
            if (c == '\n' && (prev == '\n' || (prev == '\r' && prev2 == '\n'))) return b.toByteArray();
            prev2 = prev;
            prev = c;
            if (b.size() > MAX_HEAD) throw new IOException("HTTP header too large");
        }
        if (b.size() == 0) return null;
        throw new EOFException("Connection closed inside HTTP header");
    }

    static Framing framing(Head h, boolean response, String requestMethod) {
        if (response) {
            int s = h.status();
            if ("HEAD".equals(requestMethod) || s == 204 || s == 304 || (s >= 100 && s < 200)) return Framing.NONE;
        }
        if (response && h.start.startsWith("HTTP/2")) return Framing.CLOSE; // the stream end marks the body end
        if (h.has("Transfer-Encoding", "chunked")) return Framing.CHUNKED;
        if (h.get("Content-Length") != null) return Framing.LENGTH;
        return response ? Framing.CLOSE : Framing.NONE;
    }
    static long length(Head h) throws IOException {
        try {
            long n = Long.parseLong(h.get("Content-Length").split(",")[0].trim());
            if (n < 0) throw new NumberFormatException();
            return n;
        } catch (NumberFormatException e) { throw new IOException("Bad Content-Length"); }
    }

    /** Collects body bytes. In strict mode exceeding the limit fails, otherwise the capture is truncated. */
    static final class Capture {
        final ByteArrayOutputStream data = new ByteArrayOutputStream();
        final long limit;
        final boolean strict;
        long total;
        Capture(long limit, boolean strict) { this.limit = limit; this.strict = strict; }
        void add(byte[] b, int n) throws IOException {
            total += n;
            if (strict && total > limit) throw new IOException("Body exceeds " + (limit >> 20) + " MB buffer limit");
            int room = (int) Math.min(n, limit - data.size());
            if (room > 0) data.write(b, 0, room);
        }
        boolean truncated() { return total > data.size(); }
    }

    /** Copies one body. rawOut (nullable) receives wire bytes, cap receives the de-chunked payload. */
    static void copyBody(InputStream in, OutputStream rawOut, Framing f, long len, Capture cap) throws IOException {
        switch (f) {
            case NONE -> { }
            case LENGTH -> copyN(in, rawOut, len, cap);
            case CLOSE -> {
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) > 0) {
                    cap.add(buf, n);
                    if (rawOut != null) { rawOut.write(buf, 0, n); rawOut.flush(); }
                }
            }
            case CHUNKED -> {
                while (true) {
                    String line = readLine(in);
                    long size;
                    try { size = Long.parseLong(line.split(";")[0].trim(), 16); }
                    catch (NumberFormatException e) { throw new IOException("Bad chunk size"); }
                    if (size < 0) throw new IOException("Bad chunk size");
                    if (rawOut != null) rawOut.write((line + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
                    if (size == 0) break;
                    copyN(in, rawOut, size, cap);
                    readLine(in);
                    if (rawOut != null) { rawOut.write('\r'); rawOut.write('\n'); rawOut.flush(); }
                }
                String t;
                do {
                    t = readLine(in);
                    if (rawOut != null) rawOut.write((t + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
                } while (!t.isEmpty());
            }
        }
        if (rawOut != null) rawOut.flush();
    }
    private static void copyN(InputStream in, OutputStream out, long len, Capture cap) throws IOException {
        byte[] buf = new byte[16384];
        while (len > 0) {
            int n = in.read(buf, 0, (int) Math.min(buf.length, len));
            if (n < 0) throw new EOFException("Connection closed inside HTTP body");
            cap.add(buf, n);
            if (out != null) { out.write(buf, 0, n); out.flush(); }
            len -= n;
        }
    }
    static String readLine(InputStream in) throws IOException {
        StringBuilder b = new StringBuilder();
        int c;
        while ((c = in.read()) >= 0 && c != '\n') {
            b.append((char) c);
            if (b.length() > 65536) throw new IOException("Line too long");
        }
        if (c < 0) throw new EOFException("Connection closed inside HTTP body");
        if (b.length() > 0 && b.charAt(b.length() - 1) == '\r') b.setLength(b.length() - 1);
        return b.toString();
    }

    /** Undoes gzip/deflate. Returns the input when it is not compressed or cannot be decoded. */
    static byte[] decompress(Head h, byte[] body) {
        String enc = h.get("Content-Encoding");
        if (enc == null || body.length == 0) return body;
        enc = enc.toLowerCase(Locale.ROOT).trim();
        if (enc.equals("gzip") || enc.equals("x-gzip")) return inflate(body, 0);
        if (enc.equals("deflate")) {
            byte[] r = inflate(body, 1);
            return r == body ? inflate(body, 2) : r;
        }
        return body;
    }
    private static byte[] inflate(byte[] body, int mode) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (InputStream in = mode == 0 ? new GZIPInputStream(new ByteArrayInputStream(body))
                : new InflaterInputStream(new ByteArrayInputStream(body), new Inflater(mode == 2))) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > MAX_BUFFER) break;
            }
        } catch (IOException e) {
            if (out.size() == 0) return body; // a truncated capture still yields its readable prefix
        }
        return out.toByteArray();
    }

    static byte[] fixContentLength(byte[] msg) {
        Head h = Head.parse(msg);
        byte[] body = body(msg);
        if (h.get("Transfer-Encoding") != null || (body.length == 0 && h.get("Content-Length") == null)) return msg;
        if (String.valueOf(body.length).equals(h.get("Content-Length"))) return msg;
        h.set("Content-Length", String.valueOf(body.length));
        return join(h.bytes(), body);
    }

    static byte[] simple(int code, String reason, String type, byte[] body, String... extra) {
        StringBuilder b = new StringBuilder("HTTP/1.1 " + code + " " + reason + "\r\nContent-Type: " + type
                + "\r\nContent-Length: " + body.length + "\r\nCache-Control: no-store\r\nConnection: close\r\n");
        for (String e : extra) b.append(e).append("\r\n");
        return join(b.append("\r\n").toString().getBytes(StandardCharsets.ISO_8859_1), body);
    }
}
