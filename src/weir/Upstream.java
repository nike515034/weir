package weir;

import java.io.*;
import java.net.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.*;
import javax.net.ssl.*;

/** Outgoing connections. Certificates are not verified: test targets are often self-signed. */
final class Upstream {
    record Target(String host, int port, boolean tls, String sni) {
        String hostHeader() { return (host.contains(":") ? "[" + host + "]" : host) + (port == (tls ? 443 : 80) ? "" : ":" + port); }
    }
    static final class Conn implements Closeable {
        final Target target;
        Socket socket;
        InputStream in;
        OutputStream out;
        boolean absolute; // plain HTTP through an upstream HTTP proxy
        Net net;
        String mode, protocol = "";
        H2 h2;
        Conn(Target t) { target = t; }
        boolean fits(Target t, Net n, String m) { return target.equals(t) && net.equals(n) && mode.equals(m) && (h2 == null || h2.reusable()); }
        /** The request as this connection sends it: the version in the request line follows the chosen protocol. */
        byte[] asSent(byte[] req) {
            return h2 != null ? Net.withVersion(req, "HTTP/2") : mode.equals("raw") ? req : Net.withVersion(req, mode.equals("1.0") ? "HTTP/1.0" : "HTTP/1.1");
        }
        String describe(byte[] sent) { return (Http.Head.parse(sent).part(2).trim() + "  " + protocol).trim(); }
        @Override public void close() { try { socket.close(); } catch (IOException e) { /* already gone */ } }
    }
    static final class Result {
        byte[] request, response;
        String protocol;
        long length, millis;
        boolean truncated;
    }

    private final Settings cfg;
    private volatile SSLContext ssl;

    Upstream(Settings cfg) throws GeneralSecurityException {
        this.cfg = cfg;
        clientCertificate(null, null);
    }
    /** Presents a certificate from a PKCS#12 file to servers that ask for one; null presents none. */
    void clientCertificate(java.nio.file.Path file, char[] password) throws GeneralSecurityException {
        KeyManager[] keys = null;
        if (file != null) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = java.nio.file.Files.newInputStream(file)) { ks.load(in, password); }
            catch (IOException e) { throw new GeneralSecurityException("Could not open the certificate file. Is the password right? " + e.getMessage(), e); }
            KeyManagerFactory f = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            f.init(ks, password);
            keys = f.getKeyManagers();
        }
        SSLContext c = SSLContext.getInstance("TLS");
        c.init(keys, new TrustManager[]{new X509ExtendedTrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String a, Socket s) { }
            public void checkServerTrusted(X509Certificate[] c, String a, Socket s) { }
            public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine e) { }
            public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine e) { }
            public void checkClientTrusted(X509Certificate[] c, String a) { }
            public void checkServerTrusted(X509Certificate[] c, String a) { }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }}, null);
        ssl = c;
    }

    Socket raw(String host, int port) throws IOException {
        for (String l : cfg.hosts) { // "name address", like a hosts file
            String[] p = l.trim().split("\\s+");
            if (p.length == 2 && p[0].equalsIgnoreCase(host)) { host = p[1]; break; }
        }
        if (cfg.upstreamType.equals("socks")) {
            Socket s = new Socket(new Proxy(Proxy.Type.SOCKS, new InetSocketAddress(cfg.upstreamHost, cfg.upstreamPort)));
            try { s.connect(InetSocketAddress.createUnresolved(host, port), 15000); }
            catch (IOException e) { s.close(); throw e; }
            return s;
        }
        IOException last = null;
        for (InetAddress a : InetAddress.getAllByName(host)) {
            Socket s = new Socket(Proxy.NO_PROXY);
            try {
                s.connect(new InetSocketAddress(a, port), 15000);
                s.setTcpNoDelay(true);
                return s;
            } catch (IOException e) { s.close(); last = e; }
        }
        throw last;
    }
    /** Opens a byte tunnel, through the upstream HTTP proxy when one is set. */
    Socket tunnel(String host, int port) throws IOException {
        if (!cfg.upstreamType.equals("http")) return raw(host, port);
        Socket s = raw(cfg.upstreamHost, cfg.upstreamPort);
        try {
            s.setSoTimeout(30000);
            String hp = (host.contains(":") ? "[" + host + "]" : host) + ":" + port;
            s.getOutputStream().write(("CONNECT " + hp + " HTTP/1.1\r\nHost: " + hp + "\r\n\r\n").getBytes());
            byte[] h = Http.readHead(s.getInputStream()); // unbuffered, so no tunnel bytes are swallowed
            int st = h == null ? 0 : Http.Head.parse(h).status();
            if (st < 200 || st > 299) throw new IOException("Upstream proxy refused CONNECT: " + st);
            s.setSoTimeout(0);
            return s;
        } catch (IOException e) { s.close(); throw e; }
    }

    Conn open(Target t, Net net, String mode) throws IOException { return open(t, net, mode, 120000); }
    Conn open(Target t, Net net, String mode, int timeout) throws IOException {
        Conn c = new Conn(t);
        c.net = net;
        c.mode = mode;
        boolean viaHttp = cfg.upstreamType.equals("http");
        c.absolute = viaHttp && !t.tls && !mode.equals("2");
        c.socket = c.absolute ? raw(cfg.upstreamHost, cfg.upstreamPort) : tunnel(t.host, t.port);
        try {
            c.socket.setSoTimeout(timeout);
            if (t.tls) {
                String name = t.sni != null ? t.sni : t.host;
                SSLSocket s = (SSLSocket) ssl.getSocketFactory().createSocket(c.socket, name, t.port, true);
                c.socket = s;
                SSLParameters p = s.getSSLParameters();
                if (CertAuthority.ip(name) == null)
                    try { p.setServerNames(List.of(new SNIHostName(name))); } catch (IllegalArgumentException e) { /* no SNI for odd names */ }
                net.configure(p, mode);
                s.setSSLParameters(p);
                s.startHandshake();
                c.protocol = s.getSession().getProtocol() + "  " + s.getSession().getCipherSuite();
                if (mode.equals("2") && !"h2".equals(s.getApplicationProtocol())) throw new IOException("Server does not offer HTTP/2 (ALPN)");
                if ("h2".equals(s.getApplicationProtocol())) mode = "2";
                else if (mode.equals("auto")) mode = "1.1";
            }
            c.in = new BufferedInputStream(c.socket.getInputStream());
            c.out = new BufferedOutputStream(c.socket.getOutputStream());
            if (mode.equals("2")) {
                c.h2 = new H2(c.in, c.out);
                c.in = c.h2.body;
            }
            return c;
        } catch (IOException e) { c.close(); throw e; }
        catch (RuntimeException e) { c.close(); throw new IOException("Connection setup failed: " + e.getMessage(), e); }
    }

    static void write(Conn c, byte[] req) throws IOException {
        if (c.h2 != null) { c.h2.request(req, c.target); return; }
        if (c.absolute) {
            Http.Head h = Http.Head.parse(req);
            if (h.part(1).startsWith("/")) {
                h.start = h.part(0) + " http://" + c.target.hostHeader() + h.part(1) + " " + h.part(2);
                req = Http.join(h.bytes(), Http.body(req));
            }
        }
        c.out.write(req);
        c.out.flush();
    }
    /** Next final response head; interim 1xx answers other than 101 are skipped. */
    static byte[] readResponseHead(Conn c) throws IOException {
        if (c.h2 != null) return c.h2.readHead();
        while (true) {
            byte[] h = Http.readHead(c.in);
            if (h == null) throw new EOFException("Server closed the connection without responding");
            int s = Http.Head.parse(h).status();
            if (s < 100 || s > 199 || s == 101) return h;
        }
    }

    /** Adds HTTP/2 trailers (gRPC puts its status there) to the end of the recorded header. */
    static byte[] withTrailers(Conn c, byte[] head) {
        if (c.h2 == null || c.h2.trailers.isEmpty()) return head;
        Http.Head h = Http.Head.parse(head);
        h.lines.addAll(c.h2.trailers);
        return h.bytes();
    }

    /** Reads the whole answer to a request that was already written. */
    static Result receive(Conn c, byte[] req) throws IOException {
        byte[] head = readResponseHead(c);
        Http.Head h = Http.Head.parse(head);
        Http.Capture cap = new Http.Capture(20L << 20, false);
        Http.Framing f = Http.framing(h, true, Http.Head.parse(req).part(0));
        Result r = new Result();
        try { Http.copyBody(c.in, null, f, f == Http.Framing.LENGTH ? Http.length(h) : 0, cap); }
        catch (IOException e) { // keep the partial body, it is evidence
            if (cap.total == 0) throw e;
            r.truncated = true;
        }
        r.request = req;
        r.protocol = c.describe(req);
        r.response = Http.join(withTrailers(c, head), cap.data.toByteArray());
        r.length = cap.total;
        r.truncated |= cap.truncated();
        return r;
    }

    /** One-shot send of exact bytes, used by the replay and fuzz tools. The opened connection is published so callers can abort. */
    Result send(Target t, byte[] req, Net over, java.util.function.Consumer<Conn> opened) throws IOException {
        long t0 = System.nanoTime();
        Net net = over.over(cfg.net);
        try (Conn c = open(t, net, net.mode(req))) {
            opened.accept(c);
            c.socket.setSoTimeout(30000);
            req = c.asSent(req);
            write(c, req);
            Result r = receive(c, req);
            r.millis = (System.nanoTime() - t0) / 1_000_000;
            return r;
        }
    }
}
