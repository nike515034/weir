package weir;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Consumer;

/** Template expansion for the fuzz tool. Positions are written «like this» inside a request. */
final class Fuzzer {
    enum Mode {
        EACH("One at a time: vary a single position"), SAME("Same value: one payload in every position"), PAIR("Parallel: same row from each list"), PRODUCT("Combinations: every mix of all lists");
        final String label;
        Mode(String l) { label = l; }
        @Override public String toString() { return label; }
    }
    final List<String> literal = new ArrayList<>(), base = new ArrayList<>(); // literal[0] base[0] literal[1] ... literal[n]

    Fuzzer(String template) {
        int p = 0;
        while (true) {
            int a = template.indexOf('«', p), b = a < 0 ? -1 : template.indexOf('»', a);
            if (b < 0) break;
            literal.add(template.substring(p, a));
            base.add(template.substring(a + 1, b));
            p = b + 1;
        }
        literal.add(template.substring(p));
    }
    int positions() { return base.size(); }

    long count(Mode m, List<List<String>> lists) {
        if (positions() == 0 || lists.isEmpty()) return 0;
        return switch (m) {
            case EACH -> (long) positions() * lists.get(0).size();
            case SAME -> lists.get(0).size();
            case PAIR -> lists.size() < positions() ? 0 : lists.stream().limit(positions()).mapToLong(List::size).min().orElse(0);
            case PRODUCT -> {
                if (lists.size() < positions()) yield 0;
                long n = 1;
                for (List<String> l : lists.subList(0, positions())) {
                    if (l.isEmpty()) yield 0;
                    n = n > Long.MAX_VALUE / l.size() ? Long.MAX_VALUE : n * l.size();
                }
                yield n;
            }
        };
    }
    /** Values for request number i; null keeps the base value of that position. */
    String[] values(Mode m, List<List<String>> lists, long i) {
        String[] v = new String[positions()];
        switch (m) {
            case EACH -> { int s = lists.get(0).size(); v[(int) (i / s)] = lists.get(0).get((int) (i % s)); }
            case SAME -> Arrays.fill(v, lists.get(0).get((int) i));
            case PAIR -> { for (int k = 0; k < v.length; k++) v[k] = lists.get(k).get((int) i); }
            case PRODUCT -> { for (int k = v.length - 1; k >= 0; k--) { int s = lists.get(k).size(); v[k] = lists.get(k).get((int) (i % s)); i /= s; } }
        }
        return v;
    }
    String build(String[] v) {
        StringBuilder b = new StringBuilder(literal.get(0));
        for (int i = 0; i < v.length; i++) b.append(v[i] == null ? base.get(i) : v[i]).append(literal.get(i + 1));
        return b.toString();
    }

    /** Sends and stores a tool-made request; failures are stored too, then rethrown. */
    static Upstream.Result record(Ui ui, Exchange x, Upstream.Target t, byte[] req, Net net, Consumer<Upstream.Conn> opened) throws Exception {
        x.time = System.currentTimeMillis();
        x.host = t.host(); x.port = t.port(); x.tls = t.tls();
        x.describe(req, null);
        try {
            Upstream.Result r = ui.up.send(t, req, net, opened);
            x.protocol = r.protocol;
            x.describe(r.request, r.response);
            x.respLen = r.length; x.millis = r.millis; x.truncated = r.truncated;
            ui.store.add(x, r.request, null, r.response);
            return r;
        } catch (Exception e) {
            x.error = String.valueOf(e.getMessage());
            ui.store.add(x, req, null, null);
            throw e;
        }
    }
    static String encode(String how, String s) {
        return switch (how) {
            case "URL encode" -> java.net.URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
            case "Base64" -> Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
            case "MD5" -> ToolsPanel.hash("MD5", s.getBytes(StandardCharsets.UTF_8));
            case "SHA-256" -> ToolsPanel.hash("SHA-256", s.getBytes(StandardCharsets.UTF_8));
            default -> s;
        };
    }
}
