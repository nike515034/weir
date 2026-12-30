package weir;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Builds and transforms requests: curl import, method switch, redirects, CSRF pages. */
final class Craft {
    record Made(Upstream.Target target, byte[] request) { }

    // ---- curl ----
    static Made fromCurl(String cmd) throws IOException {
        if (cmd.contains("^\"") || cmd.contains("^\n") || cmd.contains("^\r\n")) // "copy as cURL (cmd)" from a browser
            cmd = cmd.replaceAll("\\^\\r?\\n", " ").replaceAll("\\^(.)", "$1");
        List<String> a = words(cmd);
        if (a.isEmpty() || !a.get(0).replaceAll(".*[/\\\\]", "").matches("(?i)curl(\\.exe)?")) throw new IOException("This is not a curl command");
        String url = null, method = null, version = "HTTP/1.1";
        List<String> heads = new ArrayList<>();
        StringBuilder body = null;
        boolean get = false;
        for (int i = 1; i < a.size(); i++) {
            String o = a.get(i), v = null;
            if (o.startsWith("--") && o.contains("=")) { v = o.substring(o.indexOf('=') + 1); o = o.substring(0, o.indexOf('=')); }
            else if (o.matches("-[XHbdAeu].+")) { v = o.substring(2); o = o.substring(0, 2); }
            boolean takes = Set.of("-X", "--request", "-H", "--header", "-b", "--cookie", "-d", "--data", "--data-raw", "--data-binary", "--data-ascii",
                    "--data-urlencode", "--json", "-A", "--user-agent", "-e", "--referer", "-u", "--user", "--url", "-o", "--output", "-x", "--proxy", "-m", "--max-time",
                    "--connect-timeout", "--resolve", "--cacert", "-E", "--cert", "--key", "-c", "--cookie-jar", "-w", "--write-out", "--ciphers").contains(o);
            if (takes && v == null) {
                if (++i >= a.size()) throw new IOException("Missing value after " + o);
                v = a.get(i);
            }
            switch (o) {
                case "-X", "--request" -> method = v;
                case "-H", "--header" -> heads.add(v);
                case "-b", "--cookie" -> heads.add("Cookie: " + v);
                case "-A", "--user-agent" -> heads.add("User-Agent: " + v);
                case "-e", "--referer" -> heads.add("Referer: " + v);
                case "-u", "--user" -> heads.add("Authorization: Basic " + Base64.getEncoder().encodeToString(v.getBytes(StandardCharsets.UTF_8)));
                case "-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json" -> {
                    if (v.startsWith("@") && !o.equals("--data-raw")) throw new IOException("Reading the body from a file (" + v + ") is not supported");
                    if (o.equals("--data-urlencode")) {
                        int e = v.indexOf('=');
                        v = v.substring(0, e + 1) + URLEncoder.encode(v.substring(e + 1), StandardCharsets.UTF_8);
                    }
                    if (o.equals("--json")) { heads.add("Content-Type: application/json"); heads.add("Accept: application/json"); }
                    body = body == null ? new StringBuilder(v) : body.append(o.equals("--json") ? "" : "&").append(v);
                }
                case "-G", "--get" -> get = true;
                case "-I", "--head" -> method = "HEAD";
                case "--http2", "--http2-prior-knowledge" -> version = "HTTP/2";
                case "-0", "--http1.0" -> version = "HTTP/1.0";
                case "--url" -> url = v;
                case "-F", "--form" -> throw new IOException("Multipart forms (-F) are not supported");
                default -> { if (!takes && !o.startsWith("-")) url = o; }
            }
        }
        if (url == null) throw new IOException("No URL found");
        if (!url.contains("://")) url = "http://" + url;
        if (body != null && get) { url += (url.contains("?") ? "&" : "?") + body; body = null; }
        Made u = fromUrl(url, null);
        Http.Head h = new Http.Head();
        h.start = (method != null ? method : body != null ? "POST" : "GET") + " " + Http.Head.parse(u.request).part(1) + " " + version;
        for (String l : heads) if (l.indexOf(':') > 0) h.lines.add(TextCodecLatin.of(l));
        if (h.get("Host") == null) h.lines.add(0, "Host: " + u.target.hostHeader());
        if (body != null && h.get("Content-Type") == null) h.lines.add("Content-Type: application/x-www-form-urlencoded");
        if (h.get("Accept-Encoding") != null) h.set("Accept-Encoding", "gzip, deflate");
        byte[] b = body == null ? new byte[0] : body.toString().getBytes(StandardCharsets.UTF_8);
        return new Made(u.target, Http.fixContentLength(Http.join(h.bytes(), b)));
    }
    private static final class TextCodecLatin { // header lines are kept as raw bytes in Latin-1 strings
        static String of(String s) { return new String(s.replaceAll("[\r\n]", "").getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1); }
    }
    /** Splits a shell command line: '..', "..", $'..', backslash escapes and line continuations. */
    static List<String> words(String s) {
        List<String> out = new ArrayList<>();
        StringBuilder b = null;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isWhitespace(c)) { if (b != null) out.add(b.toString()); b = null; continue; }
            if (c == '\\' && i + 1 < s.length() && (s.charAt(i + 1) == '\n' || s.charAt(i + 1) == '\r')) {
                i += s.startsWith("\r\n", i + 1) ? 2 : 1;
                continue;
            }
            if (b == null) b = new StringBuilder();
            boolean ansi = c == '$' && i + 1 < s.length() && s.charAt(i + 1) == '\'';
            if (ansi) c = s.charAt(++i);
            if (c == '\'' || c == '"') {
                for (i++; i < s.length() && s.charAt(i) != c; i++) {
                    char d = s.charAt(i);
                    if (d == '\\' && i + 1 < s.length() && (ansi || (c == '"' && "\"\\$`".indexOf(s.charAt(i + 1)) >= 0))) {
                        d = s.charAt(++i);
                        if (ansi) {
                            if (d == 'u' && i + 4 < s.length()) { b.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16)); i += 4; continue; }
                            d = d == 'n' ? '\n' : d == 'r' ? '\r' : d == 't' ? '\t' : d;
                        }
                    }
                    b.append(d);
                }
            } else if (c == '\\' && i + 1 < s.length()) b.append(s.charAt(++i));
            else b.append(c);
        }
        if (b != null) out.add(b.toString());
        return out;
    }

    /** Plain GET for an absolute URL, or for one relative to a base target. */
    static Made fromUrl(String url, Upstream.Target base) throws IOException {
        url = url.trim();
        boolean tls = base != null && base.tls();
        if (url.startsWith("//")) url = (tls ? "https:" : "http:") + url;
        int s = url.indexOf("://");
        if (s < 0) throw new IOException("Not an absolute URL");
        String scheme = url.substring(0, s).toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) throw new IOException("Unsupported scheme: " + scheme);
        int e = s + 3;
        while (e < url.length() && "/?#".indexOf(url.charAt(e)) < 0) e++;
        ProxyServer.HostPort hp = ProxyServer.hostPort(url.substring(s + 3, e), scheme.equals("https") ? 443 : 80);
        String path = url.substring(e);
        int f = path.indexOf('#');
        if (f >= 0) path = path.substring(0, f);
        if (!path.startsWith("/")) path = "/" + path;
        Upstream.Target t = new Upstream.Target(hp.host(), hp.port(), scheme.equals("https"), null);
        return new Made(t, ("GET " + path.replace(" ", "%20") + " HTTP/1.1\r\nHost: " + t.hostHeader() + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
    }

    // ---- redirects ----
    /** The request a browser would send next, or null when the response is not a redirect. */
    static Made redirect(Upstream.Target t, byte[] req, byte[] resp) throws IOException {
        if (resp.length == 0) return null;
        Http.Head r = Http.Head.parse(resp), q = Http.Head.parse(req);
        int st = r.status();
        String loc = r.get("Location");
        if (loc == null || !(st == 301 || st == 302 || st == 303 || st == 307 || st == 308)) return null;
        String path = q.part(1), dir = path.replaceAll("[?#].*", "");
        if (!loc.contains("://") && !loc.startsWith("//")) {
            String root = (t.tls() ? "https://" : "http://") + (t.host().contains(":") ? "[" + t.host() + "]" : t.host()) + ":" + t.port();
            if (loc.startsWith("?")) loc = dir + loc;
            else if (!loc.startsWith("/")) loc = dir.substring(0, dir.lastIndexOf('/') + 1) + loc;
            loc = root + (loc.startsWith("/") ? loc : "/" + loc);
        }
        Made m = fromUrl(loc, t);
        boolean same = m.target.host().equalsIgnoreCase(t.host());
        Http.Head h = Http.Head.parse(req);
        boolean keep = st == 307 || st == 308 || q.part(0).equals("HEAD");
        h.start = (keep ? q.part(0) : "GET") + " " + Http.Head.parse(m.request).part(1) + " " + q.part(2);
        h.set("Host", m.target.hostHeader());
        if (!keep) for (String n : new String[]{"Content-Length", "Content-Type", "Transfer-Encoding", "Origin"}) h.remove(n);
        if (same) {
            Map<String, String> c = new LinkedHashMap<>();
            if (h.get("Cookie") != null) for (String p : h.get("Cookie").split(";\\s*")) put(c, p);
            for (String l : r.lines) if (l.regionMatches(true, 0, "Set-Cookie:", 0, 11)) put(c, l.substring(11).split(";")[0].trim());
            StringJoiner j = new StringJoiner("; ");
            c.forEach((k, v) -> j.add(k + "=" + v));
            if (!c.isEmpty()) h.set("Cookie", j.toString());
        } else { h.remove("Cookie"); h.remove("Authorization"); } // never hand credentials to another site
        Upstream.Target to = same && m.target.tls() && t.tls() ? new Upstream.Target(m.target.host(), m.target.port(), true, t.sni()) : m.target;
        return new Made(to, Http.join(h.bytes(), keep ? Http.body(req) : new byte[0]));
    }
    private static void put(Map<String, String> m, String pair) {
        int e = pair.indexOf('=');
        if (e > 0) m.put(pair.substring(0, e), pair.substring(e + 1));
    }

    /** GET with a query becomes a form POST and back. */
    static byte[] switchMethod(byte[] req) {
        Http.Head h = Http.Head.parse(req);
        String path = h.part(1);
        int q = path.indexOf('?');
        if (h.part(0).equals("GET")) {
            h.start = "POST " + (q < 0 ? path : path.substring(0, q)) + " " + h.part(2);
            h.set("Content-Type", "application/x-www-form-urlencoded");
            byte[] b = (q < 0 ? "" : path.substring(q + 1)).getBytes(StandardCharsets.ISO_8859_1);
            h.set("Content-Length", "" + b.length);
            return Http.join(h.bytes(), b);
        }
        String body = h.has("Content-Type", "x-www-form-urlencoded") ? new String(Http.body(req), StandardCharsets.ISO_8859_1).trim() : "";
        h.start = "GET " + path + (body.isEmpty() ? "" : (q < 0 ? "?" : "&") + body) + " " + h.part(2);
        for (String n : new String[]{"Content-Type", "Content-Length", "Transfer-Encoding"}) h.remove(n);
        return h.bytes();
    }

    /** A page that makes a visitor's browser send this request, to prove missing CSRF protection. */
    static String csrf(Upstream.Target t, byte[] req) {
        Http.Head h = Http.Head.parse(req);
        Exchange x = new Exchange();
        x.host = t.host(); x.port = t.port(); x.tls = t.tls();
        x.describe(req, null);
        StringBuilder b = new StringBuilder("<!DOCTYPE html>\n<meta charset=\"utf-8\">\n<title>CSRF test</title>\n");
        byte[] body = Http.body(req);
        boolean get = x.method.equals("GET"), form = h.has("Content-Type", "x-www-form-urlencoded") || body.length == 0;
        if (!form) {
            String s = TextCodec.strictUtf8(body);
            return b.append("<p>Sends the body as text/plain. It only works when the server ignores the content type.</p>\n<button onclick=\"go()\">Send</button>\n<script>\nfunction go() {\n  fetch(\"")
                    .append(js(x.url())).append("\", {method: \"").append(js(x.method)).append("\", mode: \"no-cors\", credentials: \"include\",\n    headers: {\"Content-Type\": \"text/plain\"}, body: \"")
                    .append(js(s != null ? s : "")).append("\"});\n}\n</script>\n").toString();
        }
        String url = get ? x.url().replaceAll("\\?.*", "") : x.url();
        b.append("<form action=\"").append(html(url)).append("\" method=\"").append(get ? "GET" : "POST").append("\">\n");
        for (Params.Param p : Params.parse(req, false))
            if (p.kind() == (get ? Params.Kind.QUERY : Params.Kind.FORM))
                b.append("  <input type=\"hidden\" name=\"").append(html(p.name())).append("\" value=\"").append(html(p.value())).append("\">\n");
        return b.append("  <button>Send</button>\n</form>\n").toString();
    }
    static String html(String s) { return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;"); }
    private static String js(String s) { return Params.quote(s).replace("<", "\\u003c"); }

    /** Copy of a request with some headers replaced or removed. Lines look like "Name: value"; an empty value removes. */
    static byte[] withHeaders(byte[] req, List<String> set, List<String> remove) {
        Http.Head h = Http.Head.parse(req);
        for (String n : remove) h.remove(n);
        for (String l : set) {
            int c = l.indexOf(':');
            if (c <= 0) continue;
            String v = TextCodecLatin.of(l.substring(c + 1).trim());
            if (v.isEmpty()) h.remove(l.substring(0, c).trim()); else h.set(l.substring(0, c).trim(), v);
        }
        return Http.join(h.bytes(), Http.body(req));
    }
}
