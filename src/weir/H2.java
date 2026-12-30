package weir;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Minimal HTTP/2 client: one request at a time, presented as HTTP/1-style text plus a body stream. */
final class H2 {
    private static final int DATA = 0, HEADERS = 1, RST = 3, SETTINGS = 4, PUSH = 5, PING = 6, GOAWAY = 7, WINDOW = 8, CONTINUATION = 9;
    private static final int END_STREAM = 1, ACK = 1, END_HEADERS = 4, PADDED = 8, PRIORITY = 32, OUR_WINDOW = 1 << 20;
    private static final String[] ERRORS = {"NO_ERROR", "PROTOCOL_ERROR", "INTERNAL_ERROR", "FLOW_CONTROL_ERROR", "SETTINGS_TIMEOUT", "STREAM_CLOSED",
            "FRAME_SIZE_ERROR", "REFUSED_STREAM", "CANCEL", "COMPRESSION_ERROR", "CONNECT_ERROR", "ENHANCE_YOUR_CALM", "INADEQUATE_SECURITY", "HTTP_1_1_REQUIRED"};
    private static final Set<String> HOP = Set.of("connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "http2-settings", "host");
    private final DataInputStream in;
    private final OutputStream out;
    private final Hpack hpack = new Hpack();
    private boolean first = true, goaway, ended = true;
    private int id = -1, maxFrame = 16384;
    private long connWindow = 65535, window, initialWindow = 65535;
    private byte[] head;
    private byte[] data = new byte[0];
    private int at;
    final List<String> trailers = new ArrayList<>();
    final InputStream body = new InputStream() {
        @Override public int read() throws IOException { byte[] b = new byte[1]; return read(b, 0, 1) < 0 ? -1 : b[0] & 255; }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            while (at == data.length) {
                if (ended) return -1;
                frame();
            }
            int n = Math.min(len, data.length - at);
            System.arraycopy(data, at, b, off, n);
            at += n;
            return n;
        }
    };

    H2(InputStream in, OutputStream out) throws IOException {
        this.in = new DataInputStream(in);
        this.out = out;
        out.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        send(SETTINGS, 0, 0, new byte[]{0, 2, 0, 0, 0, 0, 0, 4, 0, OUR_WINDOW >> 16, 0, 0}); // no push, 1 MB stream window
        send(WINDOW, 0, 0, i32(OUR_WINDOW));
    }
    boolean reusable() { return ended && !goaway; }

    void request(byte[] raw, Upstream.Target t) throws IOException {
        Http.Head h = Http.Head.parse(raw);
        byte[] b = Http.body(raw);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        String host = h.get("Host");
        Hpack.encode(o, ":method", h.part(0));
        Hpack.encode(o, ":scheme", t.tls() ? "https" : "http");
        Hpack.encode(o, ":authority", host != null ? host : t.hostHeader());
        Hpack.encode(o, ":path", h.part(1).isEmpty() ? "/" : h.part(1));
        for (String l : h.lines) {
            int c = l.indexOf(':');
            if (c <= 0) continue;
            String n = l.substring(0, c).trim().toLowerCase(Locale.ROOT), v = l.substring(c + 1).trim();
            if (HOP.contains(n) || (n.equals("te") && !v.equalsIgnoreCase("trailers"))) continue;
            Hpack.encode(o, n, v);
        }
        id += 2;
        head = null;
        ended = false;
        data = new byte[0];
        at = 0;
        trailers.clear();
        window = initialWindow;
        byte[] block = o.toByteArray();
        for (int p = 0; p < block.length; ) {
            int n = Math.min(maxFrame, block.length - p);
            int flags = (p + n == block.length ? END_HEADERS : 0) | (p == 0 && b.length == 0 ? END_STREAM : 0);
            send(p == 0 ? HEADERS : CONTINUATION, flags, id, Arrays.copyOfRange(block, p, p + n));
            p += n;
        }
        out.flush();
        for (int p = 0; p < b.length; ) {
            while (Math.min(window, connWindow) <= 0 && !ended) frame();
            if (ended) { // answered before the upload finished
                send(RST, 0, id, i32(0));
                goaway = true;
                break;
            }
            int n = (int) Math.min(Math.min(maxFrame, b.length - p), Math.min(window, connWindow));
            send(DATA, p + n == b.length ? END_STREAM : 0, id, Arrays.copyOfRange(b, p, p + n));
            window -= n;
            connWindow -= n;
            p += n;
        }
        out.flush();
    }
    byte[] readHead() throws IOException {
        while (head == null) {
            if (ended) throw new IOException("HTTP/2 stream ended without a response");
            frame();
        }
        return head;
    }

    private void frame() throws IOException {
        out.flush();
        int len, type;
        try { len = in.readUnsignedShort() << 8 | in.readUnsignedByte(); }
        catch (EOFException e) { throw new EOFException("Server closed the HTTP/2 connection"); }
        type = in.readUnsignedByte();
        int flags = in.readUnsignedByte(), stream = in.readInt() & 0x7FFFFFFF;
        if (first && type != SETTINGS) throw new IOException("Server did not answer with HTTP/2");
        first = false;
        if (len > 16384) throw new IOException("HTTP/2 frame too large");
        byte[] p = in.readNBytes(len);
        if (p.length < len) throw new EOFException("Server closed the HTTP/2 connection");
        boolean mine = stream == id;
        switch (type) {
            case DATA -> {
                if (len > 0) {
                    send(WINDOW, 0, 0, i32(len));
                    if (mine && (flags & END_STREAM) == 0) send(WINDOW, 0, id, i32(len));
                }
                if (!mine) return;
                byte[] d = unpad(p, flags, 0);
                if (at == data.length) { data = d; at = 0; }
                else { data = Http.join(Arrays.copyOfRange(data, at, data.length), d); at = 0; }
                if ((flags & END_STREAM) != 0) ended = true;
            }
            case HEADERS -> {
                byte[] block = unpad(p, flags, (flags & PRIORITY) != 0 ? 5 : 0);
                for (int f = flags; (f & END_HEADERS) == 0; ) {
                    int n = in.readUnsignedShort() << 8 | in.readUnsignedByte(), ty = in.readUnsignedByte();
                    f = in.readUnsignedByte();
                    in.readInt();
                    if (ty != CONTINUATION || n > 16384 || block.length > Http.MAX_HEAD) throw new IOException("Bad HTTP/2 header block");
                    byte[] more = new byte[n];
                    in.readFully(more);
                    block = Http.join(block, more);
                }
                List<String[]> hs = hpack.decode(block);
                if (!mine) return;
                String status = "";
                StringBuilder b = new StringBuilder();
                for (String[] h : hs) {
                    String v = h[1].replaceAll("[\r\n]", " ");
                    if (h[0].equals(":status")) status = v;
                    else if (head != null) trailers.add(h[0] + ": " + v);
                    else b.append(h[0]).append(": ").append(v).append("\r\n");
                }
                if (head == null && !status.startsWith("1"))
                    head = ("HTTP/2 " + status + "\r\n" + b + "\r\n").getBytes(StandardCharsets.ISO_8859_1);
                if ((flags & END_STREAM) != 0) ended = true;
            }
            case RST -> {
                if (!mine || ended) return;
                goaway = true;
                throw new IOException("Server reset the HTTP/2 stream: " + error(p, 0));
            }
            case SETTINGS -> {
                if ((flags & ACK) != 0) return;
                for (int i = 0; i + 6 <= len; i += 6) {
                    int k = (p[i] & 255) << 8 | p[i + 1] & 255;
                    long v = i32(p, i + 2) & 0xFFFFFFFFL;
                    if (k == 4) { window += v - initialWindow; initialWindow = v; }
                    if (k == 5) maxFrame = (int) Math.min(v, 65536);
                }
                send(SETTINGS, ACK, 0, new byte[0]);
            }
            case PUSH -> throw new IOException("Unexpected HTTP/2 push");
            case PING -> { if ((flags & ACK) == 0) send(PING, ACK, 0, p); }
            case GOAWAY -> {
                goaway = true;
                if (len >= 8 && !ended && (i32(p, 0) & 0x7FFFFFFF) < id) throw new IOException("Server closed the HTTP/2 connection: " + error(p, 4));
            }
            case WINDOW -> {
                if (len < 4) throw new IOException("Bad HTTP/2 window update");
                int n = i32(p, 0) & 0x7FFFFFFF;
                if (stream == 0) connWindow += n;
                else if (mine) window += n;
            }
            default -> { } // priority and extension frames
        }
        out.flush();
    }
    private static byte[] unpad(byte[] p, int flags, int skip) throws IOException {
        int pad = 0;
        if ((flags & PADDED) != 0 && p.length > 0) { pad = p[0] & 255; skip++; }
        if (skip + pad > p.length) throw new IOException("Bad HTTP/2 padding");
        return Arrays.copyOfRange(p, skip, p.length - pad);
    }
    private static String error(byte[] p, int off) {
        int c = p.length >= off + 4 ? i32(p, off) : -1;
        return c >= 0 && c < ERRORS.length ? ERRORS[c] : "code " + c;
    }
    private static int i32(byte[] b, int i) { return b[i] << 24 | (b[i + 1] & 255) << 16 | (b[i + 2] & 255) << 8 | b[i + 3] & 255; }
    private static byte[] i32(int v) { return new byte[]{(byte) (v >> 24), (byte) (v >> 16), (byte) (v >> 8), (byte) v}; }
    private void send(int type, int flags, int stream, byte[] p) throws IOException {
        out.write(new byte[]{(byte) (p.length >> 16), (byte) (p.length >> 8), (byte) p.length, (byte) type, (byte) flags});
        out.write(i32(stream));
        out.write(p);
    }
}
