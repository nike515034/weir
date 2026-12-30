package weir;

import java.util.*;
import java.util.concurrent.*;

/** Sends copies of a request so that they finish arriving at nearly the same moment, for race condition tests. */
final class Race {
    record Shot(int n, Exchange x) { }

    static List<Shot> run(Ui ui, Upstream.Target t, byte[] req, Net over, int copies) throws InterruptedException {
        Net net = over.over(ui.cfg.net);
        String mode = net.mode(req);
        CyclicBarrier ready = new CyclicBarrier(copies);
        ExecutorService pool = Executors.newFixedThreadPool(copies);
        List<Future<Shot>> fs = new ArrayList<>();
        for (int i = 0; i < copies; i++) {
            int n = i + 1;
            fs.add(pool.submit(() -> {
                Exchange x = new Exchange();
                x.source = "race";
                x.time = System.currentTimeMillis();
                x.host = t.host(); x.port = t.port(); x.tls = t.tls();
                x.describe(req, null);
                byte[] sent = req, resp = null;
                try (Upstream.Conn c = ui.up.open(t, net, mode, 30000)) {
                    sent = c.asSent(req);
                    boolean split = c.h2 == null && !c.absolute && sent.length > 1;
                    if (split) { // everything but the last byte goes out first
                        c.out.write(sent, 0, sent.length - 1);
                        c.out.flush();
                    }
                    ready.await(20, TimeUnit.SECONDS);
                    long t0 = System.nanoTime();
                    if (split) { c.out.write(sent[sent.length - 1]); c.out.flush(); }
                    else Upstream.write(c, sent);
                    Upstream.Result r = Upstream.receive(c, sent);
                    x.millis = (System.nanoTime() - t0) / 1_000_000;
                    x.protocol = r.protocol;
                    x.respLen = r.length;
                    x.truncated = r.truncated;
                    resp = r.response;
                    x.describe(sent, resp);
                } catch (Exception e) {
                    ready.reset(); // do not leave the others waiting for a connection that failed
                    x.error = e instanceof BrokenBarrierException || e instanceof TimeoutException ? "Not sent: another connection failed" : String.valueOf(e.getMessage());
                }
                ui.store.add(x, sent, null, resp);
                return new Shot(n, x);
            }));
        }
        pool.shutdown();
        List<Shot> out = new ArrayList<>();
        for (Future<Shot> f : fs)
            try { out.add(f.get()); } catch (ExecutionException e) { Log.add("Race failed: " + e.getCause()); }
        return out;
    }
}
