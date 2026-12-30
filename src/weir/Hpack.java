package weir;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** HTTP/2 header compression. Encodes plain literals only, decodes everything a server may send. */
final class Hpack {
    /** Predefined entries 1 to 61, as name=value. */
    private static final String[] STATIC = (":authority;:method=GET;:method=POST;:path=/;:path=/index.html;:scheme=http;:scheme=https;:status=200;:status=2"
            + "04;:status=206;:status=304;:status=400;:status=404;:status=500;accept-charset;accept-encoding=gzip, deflate;ac"
            + "cept-language;accept-ranges;accept;access-control-allow-origin;age;allow;authorization;cache-control;content-d"
            + "isposition;content-encoding;content-language;content-length;content-location;content-range;content-type;cookie"
            + ";date;etag;expect;expires;from;host;if-match;if-modified-since;if-none-match;if-range;if-unmodified-since;last"
            + "-modified;link;location;max-forwards;proxy-authenticate;proxy-authorization;range;referer;refresh;retry-after;"
            + "server;set-cookie;strict-transport-security;transfer-encoding;user-agent;vary;via;www-authenticate").split(";");
    /** Prefix code per byte value, as hex/bits; entry 256 is the end marker. */
    private static final String CODES = "1ff8/13 7fffd8/23 fffffe2/28 fffffe3/28 fffffe4/28 fffffe5/28 fffffe6/28 fffffe7/28 fffffe8/28 ffffea/24 3ffff"
            + "ffc/30 fffffe9/28 fffffea/28 3ffffffd/30 fffffeb/28 fffffec/28 fffffed/28 fffffee/28 fffffef/28 ffffff0/28 fff"
            + "fff1/28 ffffff2/28 3ffffffe/30 ffffff3/28 ffffff4/28 ffffff5/28 ffffff6/28 ffffff7/28 ffffff8/28 ffffff9/28 ff"
            + "ffffa/28 ffffffb/28 14/6 3f8/10 3f9/10 ffa/12 1ff9/13 15/6 f8/8 7fa/11 3fa/10 3fb/10 f9/8 7fb/11 fa/8 16/6 17/"
            + "6 18/6 0/5 1/5 2/5 19/6 1a/6 1b/6 1c/6 1d/6 1e/6 1f/6 5c/7 fb/8 7ffc/15 20/6 ffb/12 3fc/10 1ffa/13 21/6 5d/7 5"
            + "e/7 5f/7 60/7 61/7 62/7 63/7 64/7 65/7 66/7 67/7 68/7 69/7 6a/7 6b/7 6c/7 6d/7 6e/7 6f/7 70/7 71/7 72/7 fc/8 7"
            + "3/7 fd/8 1ffb/13 7fff0/19 1ffc/13 3ffc/14 22/6 7ffd/15 3/5 23/6 4/5 24/6 5/5 25/6 26/6 27/6 6/5 74/7 75/7 28/6"
            + " 29/6 2a/6 7/5 2b/6 76/7 2c/6 8/5 9/5 2d/6 77/7 78/7 79/7 7a/7 7b/7 7ffe/15 7fc/11 3ffd/14 1ffd/13 ffffffc/28 "
            + "fffe6/20 3fffd2/22 fffe7/20 fffe8/20 3fffd3/22 3fffd4/22 3fffd5/22 7fffd9/23 3fffd6/22 7fffda/23 7fffdb/23 7ff"
            + "fdc/23 7fffdd/23 7fffde/23 ffffeb/24 7fffdf/23 ffffec/24 ffffed/24 3fffd7/22 7fffe0/23 ffffee/24 7fffe1/23 7ff"
            + "fe2/23 7fffe3/23 7fffe4/23 1fffdc/21 3fffd8/22 7fffe5/23 3fffd9/22 7fffe6/23 7fffe7/23 ffffef/24 3fffda/22 1ff"
            + "fdd/21 fffe9/20 3fffdb/22 3fffdc/22 7fffe8/23 7fffe9/23 1fffde/21 7fffea/23 3fffdd/22 3fffde/22 fffff0/24 1fff"
            + "df/21 3fffdf/22 7fffeb/23 7fffec/23 1fffe0/21 1fffe1/21 3fffe0/22 1fffe2/21 7fffed/23 3fffe1/22 7fffee/23 7fff"
            + "ef/23 fffea/20 3fffe2/22 3fffe3/22 3fffe4/22 7ffff0/23 3fffe5/22 3fffe6/22 7ffff1/23 3ffffe0/26 3ffffe1/26 fff"
            + "eb/20 7fff1/19 3fffe7/22 7ffff2/23 3fffe8/22 1ffffec/25 3ffffe2/26 3ffffe3/26 3ffffe4/26 7ffffde/27 7ffffdf/27"
            + " 3ffffe5/26 fffff1/24 1ffffed/25 7fff2/19 1fffe3/21 3ffffe6/26 7ffffe0/27 7ffffe1/27 3ffffe7/26 7ffffe2/27 fff"
            + "ff2/24 1fffe4/21 1fffe5/21 3ffffe8/26 3ffffe9/26 ffffffd/28 7ffffe3/27 7ffffe4/27 7ffffe5/27 fffec/20 fffff3/2"
            + "4 fffed/20 1fffe6/21 3fffe9/22 1fffe7/21 1fffe8/21 7ffff3/23 3fffea/22 3fffeb/22 1ffffee/25 1ffffef/25 fffff4/"
            + "24 fffff5/24 3ffffea/26 7ffff4/23 3ffffeb/26 7ffffe6/27 3ffffec/26 3ffffed/26 7ffffe7/27 7ffffe8/27 7ffffe9/27"
            + " 7ffffea/27 7ffffeb/27 ffffffe/28 7ffffec/27 7ffffed/27 7ffffee/27 7ffffef/27 7fffff0/27 3ffffee/26 3fffffff/3"
            + "0";
    private static final int[][] TREE = tree(); // node -> {child0, child1}; leaves are stored as -(symbol + 1)

    private static int[][] tree() {
        List<int[]> t = new ArrayList<>();
        t.add(new int[2]);
        String[] c = CODES.split(" ");
        for (int s = 0; s < c.length; s++) {
            String[] p = c[s].split("/");
            int code = Integer.parseInt(p[0], 16), n = 0;
            for (int b = Integer.parseInt(p[1]) - 1; b > 0; b--) {
                int bit = code >> b & 1;
                if (t.get(n)[bit] == 0) { t.get(n)[bit] = t.size(); t.add(new int[2]); }
                n = t.get(n)[bit];
            }
            t.get(n)[code & 1] = -(s + 1);
        }
        return t.toArray(new int[0][]);
    }

    static void encode(ByteArrayOutputStream out, String name, String value) {
        out.write(0); // literal, not indexed, new name
        string(out, name);
        string(out, value);
    }
    private static void string(ByteArrayOutputStream out, String s) {
        byte[] b = s.getBytes(StandardCharsets.ISO_8859_1);
        int n = b.length;
        if (n < 127) out.write(n);
        else {
            out.write(127);
            for (n -= 127; n >= 128; n >>= 7) out.write(n & 127 | 128);
            out.write(n);
        }
        out.writeBytes(b);
    }

    private final Deque<String[]> table = new ArrayDeque<>(); // newest first
    private int size, max = 4096;

    /** Must see every header block of the connection, in order, because the table is shared state. */
    List<String[]> decode(byte[] block) throws IOException {
        List<String[]> out = new ArrayList<>();
        ByteArrayInputStream in = new ByteArrayInputStream(block);
        int b;
        while ((b = in.read()) >= 0) {
            if ((b & 0x80) != 0) { out.add(entry(integer(in, b, 7))); continue; }
            if ((b & 0xE0) == 0x20) {
                int n = integer(in, b, 5);
                if (n > 4096) throw new IOException("HTTP/2 header table too large");
                max = n;
                evict();
                continue;
            }
            boolean index = (b & 0x40) != 0;
            int i = integer(in, b, index ? 6 : 4);
            String[] h = {i == 0 ? string(in) : entry(i)[0], string(in)};
            out.add(h);
            if (index) {
                table.addFirst(h);
                size += h[0].length() + h[1].length() + 32;
                evict();
            }
        }
        return out;
    }
    private void evict() {
        while (size > max && !table.isEmpty()) {
            String[] h = table.removeLast();
            size -= h[0].length() + h[1].length() + 32;
        }
    }
    private String[] entry(int i) throws IOException {
        if (i >= 1 && i <= STATIC.length) {
            String s = STATIC[i - 1];
            int e = s.indexOf('=');
            return e < 0 ? new String[]{s, ""} : new String[]{s.substring(0, e), s.substring(e + 1)};
        }
        i -= STATIC.length + 1;
        if (i >= 0) for (String[] h : table) if (i-- == 0) return h;
        throw new IOException("Bad HTTP/2 header index");
    }
    private static int integer(InputStream in, int first, int bits) throws IOException {
        int m = (1 << bits) - 1, n = first & m;
        if (n < m) return n;
        for (int shift = 0; shift <= 21; shift += 7) {
            int b = in.read();
            if (b < 0) break;
            n += (b & 127) << shift;
            if ((b & 128) == 0) return n;
        }
        throw new IOException("Bad HTTP/2 header integer");
    }
    private static String string(ByteArrayInputStream in) throws IOException {
        int b = in.read();
        if (b < 0) throw new IOException("Truncated HTTP/2 header");
        int n = integer(in, b, 7);
        if (n > in.available()) throw new IOException("Truncated HTTP/2 header");
        byte[] d = in.readNBytes(n);
        if ((b & 128) == 0) return new String(d, StandardCharsets.ISO_8859_1);
        StringBuilder s = new StringBuilder();
        int node = 0;
        for (byte x : d)
            for (int k = 7; k >= 0; k--) {
                node = TREE[node][x >> k & 1];
                if (node >= 0) continue;
                if (node == -257) throw new IOException("Bad HTTP/2 header string");
                s.append((char) (-node - 1));
                node = 0;
            }
        return s.toString(); // leftover bits are padding
    }
}
