package weir;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.BiConsumer;
import java.util.regex.*;

/** Passive checks: they read captured traffic and never send anything. */
final class Checks {
    static final List<String> LEVELS = List.of("High", "Medium", "Low", "Info");
    record Hit(String level, String title, String evidence, String advice) { }

    private static final Pattern ERROR = Pattern.compile("at [\\w.$]+\\([\\w$]+\\.java:\\d+\\)|Traceback \\(most recent call last\\)|SQLSTATE\\[|\\bORA-\\d{5}\\b|"
            + "You have an error in your SQL syntax|Unclosed quotation mark after|System\\.\\w+(?:\\.\\w+)*Exception|<b>(?:Fatal error|Warning)</b>:.{1,300} on line|"
            + "Microsoft OLE DB Provider|PG::\\w*Error|java\\.(?:lang|sql|io)\\.\\w+(?:Exception|Error)");
    private static final Pattern KEY = Pattern.compile("-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|\\bAKIA[0-9A-Z]{16}\\b|\\bAIza[0-9A-Za-z_-]{35}\\b|\\bgh[pousr]_[0-9A-Za-z]{36}\\b");
    private static final Pattern PRIVATE_IP = Pattern.compile("(?<![\\d.])(?:10\\.\\d{1,3}|192\\.168|172\\.(?:1[6-9]|2\\d|3[01]))\\.\\d{1,3}\\.\\d{1,3}(?![\\d.])");
    private static final Pattern TW_ID = Pattern.compile("(?<![A-Za-z0-9])[A-Z][1289]\\d{8}(?![A-Za-z0-9])");
    private static final Pattern CARD = Pattern.compile("(?<![\\d.-])(?:4\\d{3}|5[1-5]\\d{2}|3[47]\\d{2}|35\\d{2})(?:[ -]?\\d{4}){2}[ -]?\\d{3,4}(?![\\d-])");
    private static final Set<String> SECRET = Set.of("password", "passwd", "pwd", "token", "access_token", "id_token", "sessionid", "session", "jsessionid", "apikey", "api_key", "secret", "jwt");
    private static final int LIMIT = 1 << 20;

    static List<Hit> run(Exchange x, byte[] req, byte[] resp) {
        List<Hit> out = new ArrayList<>();
        Http.Head q = Http.Head.parse(req);
        List<Params.Param> ps = Params.parse(req, false);
        for (Params.Param p : ps) {
            boolean secret = SECRET.contains(p.name().toLowerCase(Locale.ROOT)) && !p.value().isEmpty();
            if (secret && p.kind() == Params.Kind.QUERY)
                out.add(new Hit("Low", "Secret in URL", p.name() + "=...", "URLs end up in logs, history and Referer headers. Send secrets in a header or body."));
            if (secret && !x.tls && (p.kind() == Params.Kind.FORM || p.kind() == Params.Kind.JSON))
                out.add(new Hit("High", "Credentials sent without encryption", p.name() + " in the request body", "Serve the page and its form target over HTTPS only."));
        }
        if (resp.length == 0) return out;
        Http.Head h = Http.Head.parse(resp);
        int st = h.status();
        byte[] raw = Http.decompress(h, Http.body(resp));
        String text = isText(h) ? new String(raw, 0, Math.min(raw.length, LIMIT), StandardCharsets.UTF_8) : "";
        boolean html = h.has("Content-Type", "html"), page = html && st >= 200 && st < 300;

        for (String n : new String[]{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"}) {
            String v = h.get(n);
            if (v != null && v.matches(".*\\d.*")) out.add(new Hit("Info", "Software version disclosed", n + ": " + v, "Remove version numbers from response headers."));
        }
        for (String l : h.lines) {
            if (!l.regionMatches(true, 0, "Set-Cookie:", 0, 11)) continue;
            String c = l.substring(11).trim(), low = c.toLowerCase(Locale.ROOT).replaceAll("\\s*;\\s*", ";") + ";", name = c.split("[=;]")[0];
            if (low.contains("max-age=0;") || low.contains("expires=thu, 01 jan 1970") || low.contains("expires=thu, 01-jan-1970")) continue; // being deleted
            if (x.tls && !low.contains(";secure;")) out.add(new Hit("Low", "Cookie without Secure", name, "Add the Secure attribute so the cookie never travels over HTTP."));
            if (!low.contains(";httponly;")) out.add(new Hit("Low", "Cookie without HttpOnly", name, "Add HttpOnly unless scripts must read the cookie."));
            if (!low.contains(";samesite=")) out.add(new Hit("Info", "Cookie without SameSite", name, "Set SameSite=Lax or Strict to limit cross-site requests."));
        }
        if (page) {
            String csp = h.get("Content-Security-Policy");
            if (csp == null) out.add(new Hit("Info", "No Content-Security-Policy", "Header missing", "Define a policy to limit the impact of script injection."));
            if (h.get("X-Frame-Options") == null && (csp == null || !csp.toLowerCase(Locale.ROOT).contains("frame-ancestors")))
                out.add(new Hit("Low", "Page can be framed", "No X-Frame-Options and no frame-ancestors", "Send X-Frame-Options: DENY or a CSP frame-ancestors rule."));
            if (!h.has("X-Content-Type-Options", "nosniff")) out.add(new Hit("Info", "No X-Content-Type-Options", "Header missing", "Send X-Content-Type-Options: nosniff."));
            if (x.tls && h.get("Strict-Transport-Security") == null)
                out.add(new Hit("Low", "No Strict-Transport-Security", "Header missing", "Send HSTS with a long max-age."));
            if (!x.tls && text.toLowerCase(Locale.ROOT).matches("(?s).*<input[^>]+type\\s*=\\s*[\"']?password.*"))
                out.add(new Hit("Medium", "Password form on an unencrypted page", "input type=password", "Serve the login page over HTTPS only."));
            if (Pattern.compile("<title>\\s*(?:Index of /|Directory listing for )", Pattern.CASE_INSENSITIVE).matcher(text).find())
                out.add(new Hit("Low", "Directory listing", "Index page", "Turn off automatic directory indexes."));
        }
        String origin = q.get("Origin"), allow = h.get("Access-Control-Allow-Origin");
        if (allow != null && h.has("Access-Control-Allow-Credentials", "true") && (allow.equals("null") || (allow.equals(origin) && !origin.replaceFirst("^https?://", "").equalsIgnoreCase(q.get("Host")))))
            out.add(new Hit("Low", "Cross-origin access with credentials", "Access-Control-Allow-Origin: " + allow, "Confirm this origin is on a fixed allow list. Replay with another Origin: if it is echoed back, the finding is High."));

        find(ERROR, text, m -> out.add(new Hit("Low", "Error details in response", m, "Return a generic error page and log details on the server.")));
        find(KEY, text, m -> out.add(new Hit("High", "Key or secret in response", m.substring(0, Math.min(24, m.length())) + "...", "Remove the secret from the response and replace it with a new one.")));
        find(PRIVATE_IP, text, m -> { if (!m.equals(x.host)) out.add(new Hit("Info", "Internal IP address in response", m, "Remove internal addresses from responses.")); });
        all(TW_ID, text, m -> twId(m), (m, n) -> out.add(new Hit("Low", "Possible Taiwan ID number in response", mask(m) + (n > 1 ? " and " + (n - 1) + " more" : ""), "The checksum matches, which one in ten random values also does. Confirm it is real, then mask or remove it.")));
        all(CARD, text, m -> luhn(m), (m, n) -> out.add(new Hit("Low", "Possible card number in response", mask(m) + (n > 1 ? " and " + (n - 1) + " more" : ""), "The checksum matches, but confirm it is a real card number, then mask or remove it.")));
        if (html)
            for (Params.Param p : ps) {
                String v = p.value();
                if (p.kind() == Params.Kind.HEADER || p.kind() == Params.Kind.COOKIE || v.length() < 5 || !v.matches("(?s).*[<>\"'].*") || !text.contains(v)) continue;
                out.add(new Hit("Medium", "Input reflected without encoding", p.name() + " = " + v.substring(0, Math.min(80, v.length())), "Likely cross-site scripting. Confirm in a browser, then encode output for its context."));
            }
        return out;
    }
    private static boolean isText(Http.Head h) {
        String c = h.get("Content-Type");
        return c == null || c.toLowerCase(Locale.ROOT).matches(".*(text|json|xml|javascript|html).*");
    }
    private static void find(Pattern p, String s, java.util.function.Consumer<String> hit) {
        Matcher m = p.matcher(s);
        if (m.find()) hit.accept(m.group());
    }
    private static void all(Pattern p, String s, java.util.function.Predicate<String> ok, BiConsumer<String, Integer> hit) {
        Set<String> seen = new LinkedHashSet<>();
        Matcher m = p.matcher(s);
        while (m.find() && seen.size() < 100) if (ok.test(m.group())) seen.add(m.group());
        if (!seen.isEmpty()) hit.accept(seen.iterator().next(), seen.size());
    }
    private static String mask(String s) { return s.substring(0, 4) + "*".repeat(s.length() - 7) + s.substring(s.length() - 3); }
    static boolean twId(String s) {
        int l = "ABCDEFGHJKLMNPQRSTUVXYWZIO".indexOf(s.charAt(0)) + 10, sum = l / 10 + l % 10 * 9;
        for (int i = 1; i < 9; i++) sum += (s.charAt(i) - '0') * (9 - i);
        return (sum + s.charAt(9) - '0') % 10 == 0;
    }
    static boolean luhn(String s) {
        String d = s.replaceAll("\\D", "");
        int sum = 0;
        for (int i = 0; i < d.length(); i++) {
            int v = d.charAt(d.length() - 1 - i) - '0';
            if (i % 2 == 1 && (v *= 2) > 9) v -= 9;
            sum += v;
        }
        return sum % 10 == 0;
    }
}
