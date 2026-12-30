package weir;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

/** Intercepting HTTP/1.1 proxy with TLS termination and WebSocket logging. */
final class ProxyServer {
    static final long CAPTURE = 20L << 20;
    private final Settings cfg;
    private final CertAuthority ca;
    private final Upstream up;
    private final Intercept hold;
    volatile Store store;
    private ServerSocket server;
    private final Set<Socket> clients = ConcurrentHashMap.newKeySet();
    private final ExecutorService pool = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "proxy");
        t.setDaemon(true);
        return t;
    });

    ProxyServer(Settings c, CertAuthority ca, Upstream u, Intercept i, Store s) { cfg = c; this.ca = ca; up = u; hold = i; store = s; }

    synchronized void start() throws IOException {
        stop();
        ServerSocket s = new ServerSocket();
        try { s.bind(new InetSocketAddress(cfg.bind, cfg.port), 200); }
        catch (IOException e) { s.close(); throw e; }
        server = s;
        Log.add("Proxy listening on " + cfg.bind + ":" + s.getLocalPort());
        Thread t = new Thread(() -> {
            while (!s.isClosed()) {
                try {
                    Socket c = s.accept();
                    clients.add(c);
                    pool.execute(() -> handle(c));
                } catch (IOException e) { if (!s.isClosed()) Log.add("Accept failed: " + e.getMessage()); }
            }
        }, "accept");
        t.setDaemon(true);
        t.start();
    }
    synchronized void stop() {
        if (server == null) return;
        try { server.close(); } catch (IOException e) { /* closing anyway */ }
        server = null;
        for (Socket c : clients) close(c);
    }
    synchronized boolean running() { return server != null; }

    private void handle(Socket c) {
        try (c) {
            c.setTcpNoDelay(true);
            c.setSoTimeout(120000);
            serve(new BufferedInputStream(c.getInputStream()), c.getOutputStream(), c, null);
        } catch (SocketException | SocketTimeoutException | EOFException | SSLException e) {
            // normal ways for a browser connection to end
        } catch (Exception e) { Log.add("Connection error: " + e); }
        finally { clients.remove(c); }
    }

    static HostPort hostPort(String s, int def) throws IOException {
        int at = s.lastIndexOf('@');
        if (at >= 0) s = s.substring(at + 1);
        String h = s, p = null;
        if (s.startsWith("[")) {
            int e = s.indexOf(']');
            if (e < 0) throw new IOException("Bad host");
            h = s.substring(1, e);
            if (s.startsWith(":", e + 1)) p = s.substring(e + 2);
        } else if (s.indexOf(':') >= 0) {
            h = s.substring(0, s.lastIndexOf(':'));
            p = s.substring(s.lastIndexOf(':') + 1);
        }
        try {
            int port = p == null || p.isEmpty() ? def : Integer.parseInt(p);
            if (h.isEmpty() || port < 1 || port > 65535) throw new NumberFormatException();
            return new HostPort(h, port);
        } catch (NumberFormatException e) { throw new IOException("Bad host: " + s); }
    }
    record HostPort(String host, int port) { }

    private void serve(BufferedInputStream in, OutputStream rawOut, Socket client, Upstream.Target tunnel) throws IOException {
        OutputStream out = new BufferedOutputStream(rawOut);
        Upstream.Conn[] conn = new Upstream.Conn[1];
        try {
            while (true) {
                byte[] raw = Http.readHead(in);
                if (raw == null) return;
                Http.Head h = Http.Head.parse(raw);
                if (h.part(0).equals("CONNECT") && tunnel == null) {
                    connect(h, in, out, client);
                    return;
                }
                Upstream.Target t = tunnel;
                String uri = h.part(1);
                if (uri.regionMatches(true, 0, "http://", 0, 7)) {
                    int e = 7;
                    while (e < uri.length() && "/?#".indexOf(uri.charAt(e)) < 0) e++;
                    if (tunnel == null) {
                        HostPort hp = hostPort(uri.substring(7, e), 80);
                        t = new Upstream.Target(hp.host, hp.port, false, null);
                    }
                    String path = uri.substring(e);
                    h.start = h.part(0) + " " + (path.startsWith("/") ? path : "/" + path) + " " + h.part(2);
                }
                if (t == null || t.host().equalsIgnoreCase("weir.local") || self(t)) {
                    landing(h, out);
                    return;
                }
                if (!exchange(h, t, in, out, client, conn)) return;
            }
        } finally { if (conn[0] != null) conn[0].close(); }
    }

    private boolean self(Upstream.Target t) {
        return t.port() == cfg.port && (t.host().equalsIgnoreCase("localhost") || t.host().equals("127.0.0.1") || t.host().equals("::1") || t.host().equals(cfg.bind));
    }

    private void landing(Http.Head h, OutputStream out) throws IOException {
        byte[] r;
        try {
            r = switch (h.part(1)) {
                case "/ca.cer" -> Http.simple(200, "OK", "application/x-x509-ca-cert", ca.caCert.getEncoded(),
                        "Content-Disposition: attachment; filename=\"weir-ca.cer\"");
                case "/ca.pem" -> Http.simple(200, "OK", "application/x-pem-file", ca.pem().getBytes(),
                        "Content-Disposition: attachment; filename=\"weir-ca.pem\"");
                default -> page(200, "OK", "Weir proxy is running", "<p>To inspect HTTPS, download the CA certificate and install it as a trusted root:</p>"
                        + "<p><a href=\"/ca.cer\">weir-ca.cer</a> (Windows, Android) &emsp; <a href=\"/ca.pem\">weir-ca.pem</a> (macOS, Linux, Firefox)</p>"
                        + "<p>Install it only on test devices, and remove it when testing is finished.</p>");
            };
        } catch (java.security.GeneralSecurityException e) { throw new IOException(e); }
        out.write(r);
        out.flush();
    }
    static byte[] page(int code, String reason, String title, String html) {
        return Http.simple(code, reason, "text/html; charset=utf-8", ("<!DOCTYPE html><meta charset=utf-8><title>" + title
                + "</title><body style=\"font:16px system-ui;max-width:40em;margin:4em auto;padding:0 1em\"><h1 style=\"font-size:1.4em\">"
                + title + "</h1>" + html).getBytes(StandardCharsets.UTF_8));
    }
    private static String esc(String s) { return s.replace("&", "&amp;").replace("<", "&lt;"); }

    private void connect(Http.Head h, BufferedInputStream in, OutputStream out, Socket client) throws IOException {
        HostPort hp = hostPort(h.part(1), 443);
        if (Settings.matches(cfg.passthrough, hp.host)) {
            Socket s;
            try { s = up.tunnel(hp.host, hp.port); }
            catch (IOException e) {
                out.write(page(502, "Bad Gateway", "Could not connect", "<p>" + esc(String.valueOf(e.getMessage())) + "</p>"));
                out.flush();
                return;
            }
            try (s) {
                ok(out);
                client.setSoTimeout(0);
                Future<?> f = pool.submit(() -> { pipe(in, s.getOutputStream(), s); return null; });
                pipe(s.getInputStream(), out, client);
                f.cancel(false);
            }
            return;
        }
        ok(out);
        in.mark(1);
        int first = in.read();
        if (first < 0) return;
        in.reset();
        if (first != 0x16) { // plain HTTP inside the tunnel, e.g. ws://
            serve(in, out, client, new Upstream.Target(hp.host, hp.port, false, null));
            return;
        }
        byte[] consumed = in.readNBytes(Math.max(1, in.available()));
        SSLSocket s = (SSLSocket) ca.context(hp.host).getSocketFactory().createSocket(client, new ByteArrayInputStream(consumed), true);
        SSLParameters p = s.getSSLParameters();
        p.setApplicationProtocols(new String[]{"http/1.1"});
        s.setSSLParameters(p);
        try { s.startHandshake(); }
        catch (IOException e) {
            Log.add("TLS handshake with the client failed (" + hp.host + "): " + e.getMessage() + ". The client may not trust the CA, or may use certificate pinning");
            return;
        }
        String sni = CertAuthority.sni(s.getSession());
        serve(new BufferedInputStream(s.getInputStream()), s.getOutputStream(), s, new Upstream.Target(hp.host, hp.port, true, sni));
    }
    private static void ok(OutputStream out) throws IOException {
        out.write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes());
        out.flush();
    }
    private static void pipe(InputStream in, OutputStream out, Socket closeAfter) {
        try {
            byte[] b = new byte[16384];
            int n;
            while ((n = in.read(b)) > 0) { out.write(b, 0, n); out.flush(); }
        } catch (IOException e) { /* either side hung up */ }
        close(closeAfter);
    }
    private static void close(Socket s) { try { s.close(); } catch (IOException e) { /* already gone */ } }

    /** Handles one request. Returns false when the client connection must end. */
    private boolean exchange(Http.Head h, Upstream.Target t, BufferedInputStream in, OutputStream out, Socket client, Upstream.Conn[] conn)
            throws IOException {
        Exchange x = new Exchange();
        x.time = System.currentTimeMillis();
        x.host = t.host(); x.port = t.port(); x.tls = t.tls();

        if (h.has("Expect", "100-continue")) {
            out.write("HTTP/1.1 100 Continue\r\n\r\n".getBytes());
            out.flush();
            h.remove("Expect");
        }
        Http.Framing f = Http.framing(h, false, null);
        Http.Capture body = new Http.Capture(Http.MAX_BUFFER, true);
        Http.copyBody(in, null, f, f == Http.Framing.LENGTH ? Http.length(h) : 0, body);
        if (f == Http.Framing.CHUNKED) {
            h.remove("Transfer-Encoding");
            h.set("Content-Length", String.valueOf(body.total));
        }
        h.remove("Proxy-Connection");
        h.remove("Proxy-Authorization");
        boolean ws = h.has("Upgrade", "websocket");
        if (ws) h.remove("Sec-WebSocket-Extensions"); // keep frames uncompressed so they can be read
        else { h.remove("Upgrade"); h.remove("HTTP2-Settings"); }
        if (h.get("Accept-Encoding") != null) h.set("Accept-Encoding", "gzip, deflate"); // encodings the JDK can decode
        boolean keep = !h.has("Connection", "close") && (!h.part(2).equals("HTTP/1.0") || h.has("Connection", "keep-alive"));

        byte[] original = Http.join(h.bytes(), body.data.toByteArray());
        byte[] req = cfg.apply(original, Settings.REQ_HEAD, Settings.REQ_BODY);
        x.describe(req, null);
        boolean scoped = !cfg.interceptScopeOnly || cfg.inScope(t.host());
        boolean[] responseToo = new boolean[1];
        if (cfg.interceptRequests && scoped && (cfg.interceptStatic || !x.isStatic())) {
            byte[] r = hold.hold(t, false, req, null, x.method + " " + x.url(), responseToo);
            if (r == null) return dropped(x, req, null, out);
            req = r;
            x.describe(req, null);
        }
        byte[] orig = Arrays.equals(req, original) ? null : original;

        long t0 = System.nanoTime();
        byte[] head;
        try {
            Net net = cfg.net;
            String mode = net.mode(req);
            if (conn[0] != null && !conn[0].fits(t, net, mode)) { conn[0].close(); conn[0] = null; }
            boolean reused = conn[0] != null;
            if (!reused) conn[0] = up.open(t, net, mode);
            try {
                req = conn[0].asSent(req);
                Upstream.write(conn[0], req);
                head = Upstream.readResponseHead(conn[0]);
            } catch (SocketTimeoutException e) { throw e;
            } catch (IOException e) {
                if (!reused) throw e;
                conn[0].close(); // the idle keep-alive connection had gone stale
                conn[0] = up.open(t, net, mode);
                req = conn[0].asSent(req);
                Upstream.write(conn[0], req);
                head = Upstream.readResponseHead(conn[0]);
            }
        } catch (IOException e) {
            if (conn[0] != null) { conn[0].close(); conn[0] = null; }
            x.error = e instanceof UnknownHostException ? "Host not found: " + t.host() : String.valueOf(e.getMessage());
            x.millis = (System.nanoTime() - t0) / 1_000_000;
            store.add(x, req, orig, null);
            out.write(page(502, "Bad Gateway", "Weir could not get a response", "<p>" + esc(x.url()) + "</p><p>" + esc(x.error) + "</p>"));
            out.flush();
            return false;
        }

        x.protocol = conn[0].describe(req);
        boolean h2 = conn[0].h2 != null;
        Http.Head rh = Http.Head.parse(head);
        if (rh.status() == 101) {
            x.millis = (System.nanoTime() - t0) / 1_000_000;
            x.describe(req, head);
            store.add(x, req, orig, head);
            out.write(head);
            out.flush();
            websocket(x, in, out, client, conn[0]);
            return false;
        }

        f = Http.framing(rh, true, x.method);
        long len = f == Http.Framing.LENGTH ? Http.length(rh) : 0;
        boolean sse = rh.has("Content-Type", "text/event-stream");
        if (sse) conn[0].socket.setSoTimeout(0);
        boolean interceptResp = responseToo[0] || (cfg.interceptResponses && scoped && (cfg.interceptStatic || !x.isStatic()));
        boolean buffer = !sse && len <= Http.MAX_BUFFER && (interceptResp || cfg.hasRule(Settings.RESP_HEAD) || cfg.hasRule(Settings.RESP_BODY));
        boolean close = (f == Http.Framing.CLOSE && !h2) || rh.has("Connection", "close") || (rh.start.startsWith("HTTP/1.0") && !rh.has("Connection", "keep-alive"));

        byte[] resp;
        try {
            if (buffer) {
                Http.Capture cap = new Http.Capture(Http.MAX_BUFFER, true);
                Http.copyBody(conn[0].in, null, f, len, cap);
                byte[] rawBody = cap.data.toByteArray(), plain = Http.decompress(rh, rawBody);
                rh.lines.addAll(h2 ? conn[0].h2.trailers : List.of());
                if (plain != rawBody) rh.remove("Content-Encoding");
                if (f != Http.Framing.NONE) {
                    rh.remove("Transfer-Encoding");
                    rh.set("Content-Length", String.valueOf(plain.length));
                }
                resp = Http.join(rh.bytes(), plain);
                if (f != Http.Framing.NONE) resp = cfg.apply(resp, Settings.RESP_HEAD, Settings.RESP_BODY);
                x.millis = (System.nanoTime() - t0) / 1_000_000;
                if (interceptResp) {
                    x.describe(req, resp);
                    resp = hold.hold(t, true, resp, req, x.status + " " + x.method + " " + x.url(), new boolean[1]);
                    if (resp == null) return dropped(x, req, orig, out);
                }
                x.respLen = resp.length - Http.headEnd(resp);
                record(x, req, orig, resp);
                out.write(h2 ? Net.toHttp1(resp) : resp);
                out.flush();
            } else {
                Http.Capture cap = new Http.Capture(CAPTURE, false);
                try {
                    if (h2) close |= !relayH2(rh, f, conn[0], out, cap, h.part(2).equals("HTTP/1.0"));
                    else {
                        out.write(head);
                        if (sse) out.flush();
                        Http.copyBody(conn[0].in, out, f, len, cap);
                    }
                } catch (IOException e) {
                    x.error = "Response interrupted: " + e.getMessage();
                    throw e;
                } finally {
                    x.millis = (System.nanoTime() - t0) / 1_000_000;
                    x.respLen = cap.total;
                    x.truncated = cap.truncated();
                    record(x, req, orig, Http.join(Upstream.withTrailers(conn[0], head), cap.data.toByteArray()));
                }
            }
        } catch (IOException e) {
            if (buffer) {
                x.error = "Could not read response: " + e.getMessage();
                store.add(x, req, orig, head);
                out.write(page(502, "Bad Gateway", "Weir could not read the response", "<p>" + esc(x.error) + "</p>"));
                out.flush();
            }
            return false;
        }
        if (close) { conn[0].close(); conn[0] = null; }
        return keep && !close;
    }
    /** Passes an HTTP/2 answer to an HTTP/1 client. Returns false when the client connection must close to mark the end. */
    private static boolean relayH2(Http.Head rh, Http.Framing f, Upstream.Conn c, OutputStream out, Http.Capture cap, boolean old) throws IOException {
        Http.Head h = Http.Head.parse(rh.bytes());
        String declared = h.get("Content-Length");
        boolean chunk = f != Http.Framing.NONE && declared == null && !old, endByClose = f != Http.Framing.NONE && declared == null && old;
        if (chunk) h.set("Transfer-Encoding", "chunked");
        if (endByClose) h.set("Connection", "close");
        out.write(Net.toHttp1(h.bytes()));
        out.flush();
        if (f == Http.Framing.NONE) return true;
        OutputStream body = !chunk ? out : new OutputStream() {
            @Override public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }
            @Override public void write(byte[] b, int off, int n) throws IOException {
                if (n == 0) return;
                out.write((Integer.toHexString(n) + "\r\n").getBytes());
                out.write(b, off, n);
                out.write("\r\n".getBytes());
            }
            @Override public void flush() throws IOException { out.flush(); }
        };
        Http.copyBody(c.in, body, f, 0, cap);
        if (chunk) { out.write("0\r\n\r\n".getBytes()); out.flush(); }
        return !endByClose && (declared == null || declared.equals(String.valueOf(cap.total)));
    }
    private void record(Exchange x, byte[] req, byte[] orig, byte[] resp) {
        x.describe(req, resp);
        store.add(x, req, orig, resp);
    }
    private boolean dropped(Exchange x, byte[] req, byte[] orig, OutputStream out) throws IOException {
        x.error = "Dropped";
        store.add(x, req, orig, null);
        out.write(page(502, "Dropped", "Weir dropped this message", "<p>" + esc(x.url()) + "</p>"));
        out.flush();
        return false;
    }

    private void websocket(Exchange x, InputStream cin, OutputStream cout, Socket client, Upstream.Conn c) throws IOException {
        client.setSoTimeout(0);
        c.socket.setSoTimeout(0);
        Store s = store;
        Future<?> f = pool.submit(() -> frames(x, s, true, cin, c.out, c.socket));
        frames(x, s, false, c.in, cout, client);
        f.cancel(false);
    }
    private static void frames(Exchange x, Store store, boolean fromClient, InputStream in, OutputStream out, Socket closeAfter) {
        try {
            DataInputStream d = new DataInputStream(in);
            while (true) {
                ByteArrayOutputStream hb = new ByteArrayOutputStream(14);
                DataOutputStream hd = new DataOutputStream(hb);
                int b0 = d.readUnsignedByte(), b1 = d.readUnsignedByte();
                hd.writeByte(b0);
                hd.writeByte(b1);
                long len = b1 & 0x7F;
                if (len == 126) { len = d.readUnsignedShort(); hd.writeShort((int) len); }
                else if (len == 127) { len = d.readLong(); hd.writeLong(len); }
                if (len < 0) throw new IOException("Bad frame");
                byte[] mask = new byte[4];
                if ((b1 & 0x80) != 0) { d.readFully(mask); hd.write(mask); }
                out.write(hb.toByteArray());
                Http.Capture cap = new Http.Capture(1 << 20, false);
                Http.copyBody(d, out, Http.Framing.LENGTH, len, cap);
                byte[] data = cap.data.toByteArray();
                for (int i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
                store.addWs(x, fromClient, b0 & 15, data);
            }
        } catch (IOException e) { /* closed */ }
        close(closeAfter);
    }
}
