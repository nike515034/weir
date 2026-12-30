package weir;

import java.io.IOException;
import java.security.cert.X509Certificate;
import java.security.interfaces.*;
import java.util.*;
import java.util.function.*;

/** Lists what a TLS server accepts by offering suites and removing each one it picks. */
final class TlsScan {
    static final class Result {
        final Map<String, List<String>> accepted = new LinkedHashMap<>();
        final List<Checks.Hit> hits = new ArrayList<>();
        String certificate = "", report = "";
        boolean http2;
    }

    static Result run(Upstream up, Upstream.Target t, Consumer<String> progress, BooleanSupplier stop) throws IOException {
        Result r = new Result();
        up.raw(t.host(), t.port()).close(); // an unreachable host is an error, not "nothing accepted"
        for (String v : Net.TLS) {
            List<String> left = new ArrayList<>(Net.supportedCiphers()), got = new ArrayList<>();
            left.removeIf(c -> v.equals("TLSv1.3") != isTls13(c));
            int failures = 0;
            while (!left.isEmpty() && !stop.getAsBoolean()) {
                progress.accept(v + ": " + got.size() + " accepted");
                try (Upstream.Conn c = up.open(t, new Net("1.0", List.of(v), left), "1.0", 10000)) {
                    javax.net.ssl.SSLSession s = ((javax.net.ssl.SSLSocket) c.socket).getSession();
                    String suite = s.getCipherSuite();
                    if (!left.remove(suite)) break;
                    got.add(suite);
                    failures = 0;
                    if (r.certificate.isEmpty() && s.getPeerCertificates().length > 0) certificate(r, (X509Certificate) s.getPeerCertificates()[0], t);
                } catch (javax.net.ssl.SSLPeerUnverifiedException e) { // anonymous suites have no certificate
                } catch (IOException e) { if (++failures > 1) break; } // one retry, in case the refusal was a network fault
            }
            r.accepted.put(v, got);
        }
        if (!stop.getAsBoolean())
            try (Upstream.Conn c = up.open(t, new Net("2", Net.TLS, List.of()), "2", 10000)) { r.http2 = c.h2 != null; } catch (IOException e) { /* not offered */ }
        if (r.accepted.values().stream().allMatch(List::isEmpty) && !stop.getAsBoolean()) throw new IOException("The port is open, but no TLS version was accepted");
        rate(r);
        r.report = text(r, t, stop.getAsBoolean());
        return r;
    }
    private static boolean isTls13(String c) { return c.startsWith("TLS_AES_") || c.startsWith("TLS_CHACHA20_"); }

    private static void certificate(Result r, X509Certificate c, Upstream.Target t) {
        int bits = c.getPublicKey() instanceof RSAPublicKey k ? k.getModulus().bitLength() : c.getPublicKey() instanceof ECPublicKey e ? e.getParams().getCurve().getField().getFieldSize() : 0;
        r.certificate = "Subject   " + c.getSubjectX500Principal() + "\nIssuer    " + c.getIssuerX500Principal() + "\nValid     " + c.getNotBefore().toInstant() + " to " + c.getNotAfter().toInstant()
                + "\nKey       " + c.getPublicKey().getAlgorithm() + " " + bits + "\nSignature " + c.getSigAlgName();
        Date now = new Date();
        if (now.after(c.getNotAfter())) r.hits.add(new Checks.Hit("Medium", "TLS certificate expired", c.getNotAfter().toInstant().toString(), "Renew the certificate."));
        else if (c.getNotAfter().getTime() - now.getTime() < 30L * 86400000) r.hits.add(new Checks.Hit("Info", "TLS certificate expires soon", c.getNotAfter().toInstant().toString(), "Renew the certificate."));
        if (c.getSubjectX500Principal().equals(c.getIssuerX500Principal())) r.hits.add(new Checks.Hit("Low", "Self-signed TLS certificate", c.getSubjectX500Principal().toString(), "Use a certificate from a trusted authority."));
        if (bits > 0 && c.getPublicKey() instanceof RSAPublicKey && bits < 2048) r.hits.add(new Checks.Hit("Medium", "Short RSA key in TLS certificate", bits + " bits", "Use RSA 2048 or longer, or ECDSA."));
        if (c.getSigAlgName().matches("(?i)(SHA1|MD5).*")) r.hits.add(new Checks.Hit("Medium", "Weak TLS certificate signature", c.getSigAlgName(), "Reissue with SHA-256 or better."));
    }
    private static void rate(Result r) {
        for (String v : new String[]{"TLSv1", "TLSv1.1"})
            if (!r.accepted.getOrDefault(v, List.of()).isEmpty()) r.hits.add(new Checks.Hit("Medium", "Outdated TLS version accepted", v, "Allow only TLS 1.2 and 1.3."));
        Map<String, Set<String>> weak = new LinkedHashMap<>();
        r.accepted.values().forEach(l -> l.forEach(c -> {
            for (String w : Net.weakness(c).split(", ")) if (!w.isEmpty()) weak.computeIfAbsent(w, k -> new TreeSet<>()).add(c);
        }));
        weak.forEach((w, cs) -> {
            String level = Set.of("no encryption", "no authentication", "export grade").contains(w) ? "High" : Set.of("RC4", "DES", "3DES", "MD5").contains(w) ? "Medium" : "Low";
            r.hits.add(new Checks.Hit(level, "Weak cipher suites: " + w, String.join(", ", cs), "Disable these suites. Prefer ECDHE with AES-GCM or ChaCha20."));
        });
    }
    private static String text(Result r, Upstream.Target t, boolean stopped) {
        StringBuilder b = new StringBuilder(t.host() + ":" + t.port() + (stopped ? "   (stopped early, incomplete)" : "") + "\n\n" + r.certificate + "\n\nHTTP/2    " + (r.http2 ? "offered" : "not offered") + "\n");
        r.accepted.forEach((v, l) -> {
            b.append('\n').append(v).append(l.isEmpty() ? "   not accepted\n" : "\n");
            for (String c : l) b.append(String.format("  %-52s %s%n", c, Net.weakness(c)).replace("\r", ""));
        });
        return b.append("\nSSL 2 and SSL 3 were not tested. Suites unknown to this Java version cannot be detected.\n").toString();
    }
}
