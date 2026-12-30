package weir;

import java.awt.GraphicsEnvironment;
import java.nio.file.*;
import java.security.Security;

public final class Main {
    static final String VERSION = "0.1.0";

    public static void main(String[] a) throws Exception {
        java.util.Locale.setDefault(java.util.Locale.ENGLISH); // built-in dialogs follow the interface language
        boolean headless = false;
        String port = null, bind = null, project = null;
        for (int i = 0; i < a.length; i++) {
            switch (a[i]) {
                case "--headless" -> headless = true;
                case "--port" -> port = arg(a, ++i);
                case "--bind" -> bind = arg(a, ++i);
                case "--project" -> project = arg(a, ++i);
                default -> usage(a[i].equals("--help") ? 0 : 2);
            }
        }
        // Java switches off old TLS versions and ciphers. Allow them all here; Net decides what each connection offers.
        Security.setProperty("jdk.tls.disabledAlgorithms", "");
        if (!headless && GraphicsEnvironment.isHeadless()) {
            System.err.println("No graphical display found. Use --headless instead.");
            System.exit(1);
        }
        Settings cfg = Settings.load();
        if (port != null) cfg.port = Integer.parseInt(port);
        if (bind != null) cfg.bind = bind;
        CertAuthority ca = new CertAuthority(Settings.DIR);
        Store store = project == null ? Store.temp() : new Store(Path.of(project));
        Upstream up = new Upstream(cfg);
        Intercept hold = new Intercept();
        ProxyServer proxy = new ProxyServer(cfg, ca, up, hold, store);
        if (!headless) {
            Ui.launch(cfg, ca, store, up, hold, proxy);
            return;
        }
        store.onAdd = x -> System.out.println(x.id + "  " + (x.error.isEmpty() ? x.status : "ERR") + "  " + x.method + " " + x.url()
                + "  " + x.respLen + "B " + x.millis + "ms" + (x.error.isEmpty() ? "" : "  " + x.error));
        Store s = store;
        Runtime.getRuntime().addShutdownHook(new Thread(() -> { try { s.close(); } catch (java.io.IOException e) { /* exiting */ } }));
        proxy.start();
        Thread.currentThread().join();
    }
    private static String arg(String[] a, int i) {
        if (i >= a.length) usage(2);
        return a[i];
    }
    private static void usage(int code) {
        System.out.println("""
                Weir %s
                  java -jar weir.jar [--port 8080] [--bind 127.0.0.1] [--project file.weir] [--headless]""".formatted(VERSION));
        System.exit(code);
    }
}
