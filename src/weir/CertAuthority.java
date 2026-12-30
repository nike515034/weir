package weir;

import java.io.*;
import java.math.BigInteger;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.security.cert.*;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import javax.net.ssl.*;

/** Per-installation root CA plus on-demand leaf certificates, encoded by hand so no crypto library is needed. */
final class CertAuthority {
    private static final char[] PASS = "weir".toCharArray();
    private static final String SHA256_RSA = "1.2.840.113549.1.1.11";
    private final SecureRandom rnd = new SecureRandom();
    private final PrivateKey caKey;
    final X509Certificate caCert;
    private final KeyPair leafKey;
    private final Map<String, X509Certificate[]> leaves = new ConcurrentHashMap<>();
    private final Map<String, SSLContext> contexts = new ConcurrentHashMap<>();

    CertAuthority(Path dir) throws Exception {
        Files.createDirectories(dir);
        Path file = dir.resolve("ca.p12");
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyStore ks = KeyStore.getInstance("PKCS12");
        if (Files.exists(file)) {
            try (InputStream in = Files.newInputStream(file)) { ks.load(in, PASS); }
            caKey = (PrivateKey) ks.getKey("ca", PASS);
            caCert = (X509Certificate) ks.getCertificate("ca");
        } else {
            KeyPair kp = g.generateKeyPair();
            caKey = kp.getPrivate();
            byte[] name = name("Weir Local CA " + String.format("%08x", rnd.nextInt()));
            caCert = sign(name, name, kp.getPublic(), kp.getPublic(), 3650, true, null);
            ks.load(null, null);
            ks.setKeyEntry("ca", caKey, PASS, new java.security.cert.Certificate[]{caCert});
            try { Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))); }
            catch (UnsupportedOperationException e) { Files.createFile(file); } // Windows: the profile folder ACL applies
            try (OutputStream out = Files.newOutputStream(file)) { ks.store(out, PASS); }
        }
        leafKey = g.generateKeyPair();
    }

    String pem() throws GeneralSecurityException {
        return "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(caCert.getEncoded())
                + "\n-----END CERTIFICATE-----\n";
    }
    /** File name Android expects in its system store: OpenSSL subject_hash_old + ".0". */
    String androidName() throws GeneralSecurityException {
        byte[] m = MessageDigest.getInstance("MD5").digest(caCert.getSubjectX500Principal().getEncoded());
        return String.format("%02x%02x%02x%02x.0", m[3], m[2], m[1], m[0]);
    }

    private X509Certificate[] leaf(String host) {
        return leaves.computeIfAbsent(host.toLowerCase(Locale.ROOT), h -> {
            try {
                return new X509Certificate[]{sign(caCert.getSubjectX500Principal().getEncoded(),
                        name(h.length() > 64 ? h.substring(0, 64) : h), leafKey.getPublic(), caCert.getPublicKey(), 365, false, h), caCert};
            } catch (Exception e) { throw new IllegalStateException(e); }
        });
    }

    /** Server-side context that answers with a certificate for the SNI name, or fallbackHost without SNI. */
    SSLContext context(String fallbackHost) {
        return contexts.computeIfAbsent(fallbackHost, h -> {
            try {
                SSLContext c = SSLContext.getInstance("TLS");
                c.init(new KeyManager[]{new Km(h)}, null, null);
                return c;
            } catch (GeneralSecurityException e) { throw new IllegalStateException(e); }
        });
    }
    static String sni(SSLSession s) {
        if (s instanceof ExtendedSSLSession x)
            for (SNIServerName n : x.getRequestedServerNames())
                if (n.getType() == 0) return new String(n.getEncoded(), StandardCharsets.US_ASCII);
        return null;
    }
    private final class Km extends X509ExtendedKeyManager {
        final String fallback;
        Km(String f) { fallback = f; }
        public String chooseServerAlias(String type, Principal[] i, Socket s) {
            if (!"RSA".equals(type)) return null;
            String n = s instanceof SSLSocket x ? sni(x.getHandshakeSession()) : null;
            return n != null ? n : fallback;
        }
        public X509Certificate[] getCertificateChain(String alias) { return leaf(alias); }
        public PrivateKey getPrivateKey(String alias) { return leafKey.getPrivate(); }
        public String[] getServerAliases(String t, Principal[] i) { return new String[]{fallback}; }
        public String[] getClientAliases(String t, Principal[] i) { return null; }
        public String chooseClientAlias(String[] t, Principal[] i, Socket s) { return null; }
    }

    // ---- DER ----
    private X509Certificate sign(byte[] issuer, byte[] subject, PublicKey key, PublicKey issuerKey, int days, boolean ca, String host)
            throws Exception {
        byte[] alg = tlv(0x30, oid(SHA256_RSA), tlv(5));
        Instant now = Instant.now();
        List<byte[]> ext = new ArrayList<>();
        ext.add(ext("2.5.29.19", true, ca ? tlv(0x30, tlv(1, new byte[]{-1})) : tlv(0x30)));
        ext.add(ext("2.5.29.15", true, ca ? new byte[]{3, 2, 1, 6} : new byte[]{3, 2, 5, (byte) 0xA0}));
        ext.add(ext("2.5.29.14", false, tlv(4, keyId(key))));
        ext.add(ext("2.5.29.35", false, tlv(0x30, tlv(0x80, keyId(issuerKey)))));
        if (!ca) {
            ext.add(ext("2.5.29.37", false, tlv(0x30, oid("1.3.6.1.5.5.7.3.1"))));
            byte[] ip = ip(host);
            ext.add(ext("2.5.29.17", false,
                    tlv(0x30, ip != null ? tlv(0x87, ip) : tlv(0x82, host.getBytes(StandardCharsets.US_ASCII)))));
        }
        byte[] tbs = tlv(0x30, tlv(0xA0, integer(BigInteger.TWO)), integer(new BigInteger(120, rnd).setBit(119)), alg, issuer,
                tlv(0x30, time(now.minus(Duration.ofDays(2))), time(now.plus(Duration.ofDays(days)))), subject, key.getEncoded(),
                tlv(0xA3, tlv(0x30, ext.toArray(new byte[0][]))));
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(caKey);
        s.update(tbs);
        byte[] cert = tlv(0x30, tbs, alg, tlv(3, new byte[]{0}, s.sign()));
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(cert));
    }
    static byte[] ip(String h) {
        if (h == null || !(h.matches("[0-9.]+") || h.contains(":"))) return null;
        try { return java.net.InetAddress.getByName(h).getAddress(); } catch (IOException e) { return null; }
    }
    private static byte[] keyId(PublicKey k) throws GeneralSecurityException { return MessageDigest.getInstance("SHA-1").digest(k.getEncoded()); }
    private static byte[] ext(String id, boolean critical, byte[] v) {
        return critical ? tlv(0x30, oid(id), tlv(1, new byte[]{-1}), tlv(4, v)) : tlv(0x30, oid(id), tlv(4, v));
    }
    private static byte[] name(String cn) {
        return tlv(0x30, tlv(0x31, tlv(0x30, oid("2.5.4.10"), tlv(0x0C, "Weir".getBytes()))),
                tlv(0x31, tlv(0x30, oid("2.5.4.3"), tlv(0x0C, cn.getBytes(StandardCharsets.UTF_8)))));
    }
    private static byte[] time(Instant t) {
        return tlv(0x17, DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC).format(t).getBytes());
    }
    private static byte[] integer(BigInteger i) { return tlv(2, i.toByteArray()); }
    private static byte[] oid(String s) {
        String[] p = s.split("\\.");
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(Integer.parseInt(p[0]) * 40 + Integer.parseInt(p[1]));
        for (int i = 2; i < p.length; i++) {
            int v = Integer.parseInt(p[i]), shift = 28;
            while (shift > 0 && v >> shift == 0) shift -= 7;
            for (; shift > 0; shift -= 7) o.write(0x80 | (v >> shift & 0x7F));
            o.write(v & 0x7F);
        }
        return tlv(6, o.toByteArray());
    }
    private static byte[] tlv(int tag, byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(tag);
        if (n < 128) o.write(n);
        else {
            byte[] l = BigInteger.valueOf(n).toByteArray();
            int skip = l[0] == 0 ? 1 : 0;
            o.write(0x80 | (l.length - skip));
            o.write(l, skip, l.length - skip);
        }
        for (byte[] p : parts) o.writeBytes(p);
        return o.toByteArray();
    }
}
