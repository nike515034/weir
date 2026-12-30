package weir;

import java.io.IOException;
import java.util.*;
import javax.net.ssl.*;

/** Protocol choices for outgoing connections. In a per-request override, null means "use the global value". */
record Net(String http, List<String> tls, List<String> ciphers) {
    static final List<String> TLS = List.of("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3");
    static final List<String> HTTP = List.of("sent", "1.0", "1.1", "2", "auto");
    static final List<String> HTTP_LABELS = List.of("As written", "HTTP/1.0", "HTTP/1.1", "HTTP/2", "Auto (ALPN)");
    static final Net GLOBAL = new Net(null, null, null);
    private static List<String> all;

    Net over(Net g) { return new Net(http != null ? http : g.http, tls != null ? tls : g.tls, ciphers != null ? ciphers : g.ciphers); }

    /** Concrete mode for one request: raw, 1.0, 1.1, 2 or auto. "As written" follows the version in the request line. */
    String mode(byte[] req) {
        Http.Head h = Http.Head.parse(req);
        String m = !http.equals("sent") ? http : h.part(2).trim().startsWith("HTTP/2") ? "2" : "raw";
        return h.has("Upgrade", "websocket") && (m.equals("2") || m.equals("auto")) ? "1.1" : m;
    }

    static synchronized List<String> supportedCiphers() {
        if (all == null)
            try {
                SSLContext c = SSLContext.getInstance("TLS");
                c.init(null, null, null);
                all = Arrays.stream(c.getSupportedSSLParameters().getCipherSuites())
                        .filter(x -> !x.contains("KRB5") && !x.equals("TLS_EMPTY_RENEGOTIATION_INFO_SCSV")).toList();
            } catch (java.security.GeneralSecurityException e) { throw new IllegalStateException(e); }
        return all;
    }
    /** Used when nothing is chosen: everything that still authenticates and encrypts, however old. */
    static List<String> defaultCiphers() { return supportedCiphers().stream().filter(x -> !x.contains("_anon_") && !x.contains("_NULL_")).toList(); }

    static String weakness(String c) {
        List<String> w = new ArrayList<>();
        if (c.contains("_NULL_")) w.add("no encryption");
        if (c.contains("_anon_")) w.add("no authentication");
        if (c.contains("EXPORT")) w.add("export grade");
        if (c.contains("RC4")) w.add("RC4");
        if (c.contains("3DES")) w.add("3DES");
        else if (c.contains("_DES")) w.add("DES");
        if (c.endsWith("MD5")) w.add("MD5");
        if (c.contains("_CBC_")) w.add("CBC");
        if (c.startsWith("TLS_RSA_") || c.startsWith("SSL_RSA_") || c.contains("_ECDH_")) w.add("no forward secrecy");
        return String.join(", ", w);
    }

    void configure(SSLParameters p, String mode) throws IOException {
        List<String> cs = ciphers.isEmpty() ? defaultCiphers() : ciphers.stream().filter(supportedCiphers()::contains).toList();
        if (cs.isEmpty()) throw new IOException("This Java version supports none of the chosen cipher suites");
        if (tls.isEmpty()) throw new IOException("No TLS version is enabled");
        p.setProtocols(tls.toArray(new String[0]));
        p.setCipherSuites(cs.toArray(new String[0]));
        p.setApplicationProtocols(switch (mode) {
            case "2" -> new String[]{"h2"};
            case "auto" -> new String[]{"h2", "http/1.1"};
            case "1.0" -> new String[0]; // servers of that age know nothing of ALPN
            default -> new String[]{"http/1.1"};
        });
    }
    /** Rewrites an HTTP/2 status line for a client that speaks HTTP/1. */
    static byte[] toHttp1(byte[] resp) {
        String s = new String(resp, 0, Math.min(7, resp.length), java.nio.charset.StandardCharsets.ISO_8859_1);
        if (!s.equals("HTTP/2 ")) return resp;
        Http.Head h = Http.Head.parse(resp);
        h.start = "HTTP/1.1 " + h.status() + " " + (h.status() == 200 ? "OK" : "");
        return Http.join(h.bytes(), Http.body(resp));
    }
    /** Changes only the version in the request line, leaving every other byte alone. */
    static byte[] withVersion(byte[] req, String version) {
        int e = 0;
        while (e < req.length && req[e] != '\n') e++;
        int end = e > 0 && req[e - 1] == '\r' ? e - 1 : e;
        String[] p = new String(req, 0, end, java.nio.charset.StandardCharsets.ISO_8859_1).split(" ", 3);
        if (p.length < 2 || (p.length == 3 && p[2].equals(version))) return req;
        return Http.join((p[0] + " " + p[1] + " " + version).getBytes(java.nio.charset.StandardCharsets.ISO_8859_1), Arrays.copyOfRange(req, end, req.length));
    }
}
