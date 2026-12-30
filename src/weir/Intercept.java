package weir;

import java.util.*;
import java.util.concurrent.CompletableFuture;

/** Messages held for the user. Proxy threads block until each one is forwarded or dropped. */
final class Intercept {
    static final class Held {
        final Upstream.Target target;
        final boolean response;
        final byte[] data, request;
        final String title;
        volatile boolean responseToo;
        final CompletableFuture<Optional<byte[]>> decision = new CompletableFuture<>();
        Held(Upstream.Target t, boolean r, byte[] d, byte[] request, String title) { target = t; response = r; data = d; this.request = request; this.title = title; }
        void forward(byte[] d) { decision.complete(Optional.of(d)); }
        void drop() { decision.complete(Optional.empty()); }
    }
    private final List<Held> queue = new ArrayList<>();
    volatile Runnable onChange = () -> { };

    /** Returns the bytes to send, or null when dropped. */
    byte[] hold(Upstream.Target t, boolean response, byte[] data, byte[] request, String title, boolean[] responseToo) {
        Held h = new Held(t, response, data, request, title);
        synchronized (queue) { queue.add(h); }
        onChange.run();
        try {
            byte[] r = h.decision.join().orElse(null);
            responseToo[0] = h.responseToo;
            return r;
        }
        finally {
            synchronized (queue) { queue.remove(h); }
            onChange.run();
        }
    }
    List<Held> list() { synchronized (queue) { return new ArrayList<>(queue); } }
    void releaseAll(boolean responses) { for (Held h : list()) if (h.response == responses) h.forward(h.data); }
}
