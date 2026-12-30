package weir;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;

/** User preferences, stored as a properties file in the home folder. Fields are replaced, never mutated, so readers need no lock. */
final class Settings {
    record Rule(boolean on, String target, String pattern, String replacement) { }
    static final String REQ_HEAD = "Request header", REQ_BODY = "Request body", RESP_HEAD = "Response header", RESP_BODY = "Response body";
    static final Path DIR = Path.of(System.getProperty("weir.home", System.getProperty("user.home") + File.separator + ".weir"));

    volatile String bind = "127.0.0.1", upstreamType = "none", upstreamHost = "", browser = "";
    volatile int port = 8080, upstreamPort = 8080;
    volatile boolean dark, interceptRequests, interceptResponses, interceptScopeOnly = true, interceptStatic, browserKeep;
    volatile List<String> scope = List.of(), passthrough = List.of(), hosts = List.of();
    volatile Net net = new Net("sent", Net.TLS, List.of());
    volatile List<Rule> rules = List.of();

    static Settings load() {
        Settings s = new Settings();
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(DIR.resolve("settings.properties"))) { p.load(r); }
        catch (IOException | IllegalArgumentException e) { return s; }
        s.bind = p.getProperty("bind", s.bind);
        s.port = num(p, "port", s.port);
        s.dark = Boolean.parseBoolean(p.getProperty("theme.dark", "false"));
        s.interceptScopeOnly = Boolean.parseBoolean(p.getProperty("interceptScopeOnly", "true"));
        s.upstreamType = p.getProperty("upstream.type", "none");
        s.upstreamHost = p.getProperty("upstream.host", "");
        s.upstreamPort = num(p, "upstream.port", 8080);
        s.scope = lines(p.getProperty("scope", ""));
        s.hosts = lines(p.getProperty("hosts", ""));
        s.interceptStatic = Boolean.parseBoolean(p.getProperty("interceptStatic", "false"));
        s.browser = p.getProperty("browser.path", "");
        s.browserKeep = Boolean.parseBoolean(p.getProperty("browser.keep", "false"));
        s.passthrough = lines(p.getProperty("passthrough", ""));
        String http = p.getProperty("net.http", "sent");
        List<String> tls = lines(p.getProperty("net.tls", String.join("\n", Net.TLS))).stream().filter(Net.TLS::contains).toList();
        s.net = new Net(Net.HTTP.contains(http) ? http : "sent", tls.isEmpty() ? Net.TLS : tls, lines(p.getProperty("net.ciphers", "")));
        List<Rule> rs = new ArrayList<>();
        for (int i = 0; p.containsKey("rule." + i + ".pattern"); i++)
            rs.add(new Rule(Boolean.parseBoolean(p.getProperty("rule." + i + ".on")), target(p.getProperty("rule." + i + ".target", REQ_HEAD)),
                    p.getProperty("rule." + i + ".pattern"), p.getProperty("rule." + i + ".replacement", "")));
        s.rules = List.copyOf(rs);
        return s;
    }
    /** Early builds stored these names in Chinese. */
    private static String target(String s) {
        return switch (s) {
            case "\u8acb\u6c42\u6a19\u982d" -> REQ_HEAD;
            case "\u8acb\u6c42\u5167\u5bb9" -> REQ_BODY;
            case "\u56de\u61c9\u6a19\u982d" -> RESP_HEAD;
            case "\u56de\u61c9\u5167\u5bb9" -> RESP_BODY;
            default -> s;
        };
    }
    private static int num(Properties p, String k, int d) {
        try { return Integer.parseInt(p.getProperty(k, "" + d)); } catch (NumberFormatException e) { return d; }
    }
    static List<String> lines(String s) { return s.lines().map(String::trim).filter(x -> !x.isEmpty()).toList(); }

    synchronized void save() {
        Properties p = new Properties();
        p.setProperty("bind", bind);
        p.setProperty("port", "" + port);
        p.setProperty("theme.dark", "" + dark);
        p.setProperty("interceptScopeOnly", "" + interceptScopeOnly);
        p.setProperty("upstream.type", upstreamType);
        p.setProperty("upstream.host", upstreamHost);
        p.setProperty("upstream.port", "" + upstreamPort);
        p.setProperty("scope", String.join("\n", scope));
        p.setProperty("hosts", String.join("\n", hosts));
        p.setProperty("interceptStatic", "" + interceptStatic);
        p.setProperty("browser.path", browser);
        p.setProperty("browser.keep", "" + browserKeep);
        p.setProperty("passthrough", String.join("\n", passthrough));
        p.setProperty("net.http", net.http());
        p.setProperty("net.tls", String.join("\n", net.tls()));
        p.setProperty("net.ciphers", String.join("\n", net.ciphers()));
        int i = 0;
        for (Rule r : rules) {
            p.setProperty("rule." + i + ".on", "" + r.on);
            p.setProperty("rule." + i + ".target", r.target);
            p.setProperty("rule." + i + ".pattern", r.pattern);
            p.setProperty("rule." + i++ + ".replacement", r.replacement);
        }
        try {
            Files.createDirectories(DIR);
            try (Writer w = Files.newBufferedWriter(DIR.resolve("settings.properties"))) { p.store(w, "Weir"); }
        } catch (IOException e) { Log.add("Could not save settings: " + e.getMessage()); }
    }

    static boolean matches(List<String> globs, String host) {
        for (String g : globs) {
            if (g.startsWith("*.") && host.equalsIgnoreCase(g.substring(2))) return true;
            StringBuilder re = new StringBuilder();
            for (String part : g.split("\\*", -1)) re.append(re.length() > 0 ? ".*" : "").append(Pattern.quote(part));
            if (Pattern.compile(re.toString(), Pattern.CASE_INSENSITIVE).matcher(host).matches()) return true;
        }
        return false;
    }
    /** An empty scope means everything is in scope. */
    boolean inScope(String host) { return scope.isEmpty() || matches(scope, host); }
    boolean hasRule(String target) { return rules.stream().anyMatch(r -> r.on && r.target.equals(target)); }

    byte[] apply(byte[] msg, String headTarget, String bodyTarget) {
        if (!hasRule(headTarget) && !hasRule(bodyTarget)) return msg;
        int e = Http.headEnd(msg);
        var latin = java.nio.charset.StandardCharsets.ISO_8859_1;
        String head = new String(msg, 0, e, latin).replace("\r\n", "\n");
        byte[] raw = Arrays.copyOfRange(msg, e, msg.length);
        String body = TextCodec.strictUtf8(raw);
        boolean utf8 = body != null;
        if (!utf8) body = new String(raw, latin);
        for (Rule r : rules) {
            if (!r.on) continue;
            try {
                if (r.target.equals(headTarget)) head = Pattern.compile(r.pattern, Pattern.MULTILINE).matcher(head).replaceAll(r.replacement);
                else if (r.target.equals(bodyTarget)) body = Pattern.compile(r.pattern).matcher(body).replaceAll(r.replacement);
            } catch (RuntimeException x) { Log.add("Replace rule error in \"" + r.pattern + "\": " + x.getMessage()); }
        }
        head = head.replaceAll("\n{2,}", "\n").stripTrailing() + "\n\n"; // deleting a header must not end the header block early
        return Http.fixContentLength(Http.join(TextCodec.toBytes(head.replace("\n", "\r\n"), false), TextCodec.toBytes(body, utf8)));
    }
}
