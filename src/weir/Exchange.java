package weir;

import java.util.*;

/** Metadata of one request/response pair. Message bytes stay in the project file. */
final class Exchange {
    long id, time, respLen, millis;
    String host = "", method = "", path = "", mime = "", error = "", note = "", protocol = "", source = "proxy";
    int port, status, colour;
    boolean tls, edited, truncated, deleted;
    long offset;
    int reqLen, origLen, respStored;
    final List<long[]> ws = Collections.synchronizedList(new ArrayList<>()); // {offset, length, fromClient, opcode, time}

    String url() {
        boolean std = port == (tls ? 443 : 80);
        String h = host.contains(":") ? "[" + host + "]" : host;
        return (tls ? "https://" : "http://") + h + (std ? "" : ":" + port) + path;
    }
    boolean isStatic() { return path.matches("(?i)[^?]*\\.(png|jpe?g|gif|ico|svg|css|woff2?|ttf|otf|mp4|webp|map)(\\?.*)?"); }
    void describe(byte[] req, byte[] resp) {
        Http.Head h = Http.Head.parse(req);
        method = h.part(0);
        path = h.part(1);
        if (resp == null) return;
        Http.Head r = Http.Head.parse(resp);
        status = r.status();
        String ct = r.get("Content-Type");
        mime = ct == null ? "" : ct.split(";")[0].trim();
    }
}
