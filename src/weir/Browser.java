package weir;

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.TimeUnit;

/** Starts the installed Chrome in its own profile, sent through Weir and accepting only Weir's CA besides the normal ones. */
final class Browser {
    private static final String TEMP = "chrome-temp-", KEPT = "chrome-profile", PID = "weir.pid";
    private final Settings cfg;
    private final CertAuthority ca;
    private Process process;
    private Path profile;
    private String proxy = "";

    Browser(Settings cfg, CertAuthority ca) { this.cfg = cfg; this.ca = ca; }

    /** Path of the installed Chrome (or Chromium on Linux), or null. */
    static Path find() {
        String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        List<String> l = new ArrayList<>();
        if (os.startsWith("windows")) {
            for (String v : new String[]{"PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"})
                if (System.getenv(v) != null) l.add(System.getenv(v) + "\\Google\\Chrome\\Application\\chrome.exe");
        } else if (os.startsWith("mac")) {
            String app = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
            l.add(app);
            l.add(System.getProperty("user.home") + app);
        } else for (String n : new String[]{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"})
            for (String d : Objects.requireNonNullElse(System.getenv("PATH"), "").split(File.pathSeparator)) if (!d.isEmpty()) l.add(d + "/" + n);
        for (String s : l) if (Files.isExecutable(Path.of(s))) return Path.of(s);
        return null;
    }
    /** What Chrome compares with each key in the certificate chain: Base64 of the SHA-256 of the public key. */
    static String pin(CertAuthority ca) throws GeneralSecurityException {
        return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(ca.caCert.getPublicKey().getEncoded()));
    }
    static String proxyAddress(String bind, int port) {
        String h = bind.equals("0.0.0.0") || bind.equals("::") || bind.isBlank() ? "127.0.0.1" : bind;
        return (h.contains(":") && !h.startsWith("[") ? "[" + h + "]" : h) + ":" + port;
    }
    static List<String> command(Path exe, Path profile, String proxy, String pin, String url) {
        return new ArrayList<>(List.of(exe.toString(), "--user-data-dir=" + profile, "--proxy-server=http://" + proxy,
                "--proxy-bypass-list=<-loopback>", // by default Chrome never proxies localhost
                "--ignore-certificate-errors-spki-list=" + pin,
                "--no-first-run", "--no-default-browser-check", "--disable-search-engine-choice-screen",
                "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-domain-reliability", // less noise in Traffic
                "--disable-client-side-phishing-detection", "--disable-default-apps",
                // The first two keep plain HTTP targets plain, the rest stop Google lookups of its own
                "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,OptimizationHints,OptimizationGuideModelDownloading,NetworkTimeServiceQuerying,"
                        + "HashPrefixRealTimeLookups,MediaRouter,Translate,CaptivePortalService",
                "--new-window", url));
    }

    synchronized boolean running() { return process != null && process.isAlive(); }

    /** Opens a window. A second call while Chrome runs adds a window to the same session. */
    synchronized void open(String url) throws IOException, GeneralSecurityException {
        Path exe = cfg.browser.isBlank() ? find() : Path.of(cfg.browser);
        if (exe == null) throw new IOException("Chrome was not found. Set its path in Settings.");
        if (!Files.isRegularFile(exe)) throw new IOException("There is no file at " + exe + ". Check the Chrome path in Settings.");
        String to = proxyAddress(cfg.bind, cfg.port);
        if (running()) {
            if (!to.equals(proxy)) throw new IOException("The listener has changed since this Chrome was opened. Close it and try again.");
            new ProcessBuilder(command(exe, profile, to, pin(ca), url)).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
            return;
        }
        removeOld();
        boolean keep = cfg.browserKeep;
        Files.createDirectories(Settings.DIR);
        Path dir = keep ? Files.createDirectories(Settings.DIR.resolve(KEPT)) : Files.createTempDirectory(Settings.DIR, TEMP);
        if (alive(dir)) throw new IOException("This Chrome profile is already open from another Weir window. Close it first.");
        Process p = new ProcessBuilder(command(exe, dir, to, pin(ca), url)).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        Files.writeString(dir.resolve(PID), "" + p.pid());
        process = p;
        profile = dir;
        proxy = to;
        long began = System.nanoTime();
        p.onExit().thenAccept(x -> {
            if (x.exitValue() != 0 && System.nanoTime() - began < 5_000_000_000L) Log.add("Chrome closed right away (code " + x.exitValue() + "). On Linux it does not run as root");
            else Log.add("Chrome closed");
            if (!keep) delete(dir);
        });
    }

    /** Asks Chrome to close, so a kept profile is written out, and removes a temporary one. */
    void close() {
        Process p;
        Path dir;
        synchronized (this) {
            if (!running()) return;
            p = process;
            dir = profile;
        }
        try {
            boolean gone = false;
            for (int i = 0; i < 8 && !gone; i++) {
                // On Windows destroy() would kill it. taskkill without /F closes one window per call
                if (File.separatorChar == '\\') new ProcessBuilder("taskkill", "/PID", "" + p.pid()).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
                else if (i == 0) p.destroy();
                gone = p.waitFor(600, TimeUnit.MILLISECONDS);
            }
            if (!gone) p.destroyForcibly().waitFor(2, TimeUnit.SECONDS);
        } catch (IOException e) { p.destroyForcibly(); }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        if (dir.getFileName().toString().startsWith(TEMP)) delete(dir);
    }

    /** Deletes the kept logins. */
    synchronized void clearKept() throws IOException {
        Path d = Settings.DIR.resolve(KEPT);
        if (alive(d)) throw new IOException("Close the Chrome opened by Weir first.");
        if (Files.exists(d) && !delete(d)) throw new IOException("Some files in " + d + " could not be deleted.");
    }
    /** Temporary profiles left by a crash. */
    private static void removeOld() {
        try (DirectoryStream<Path> l = Files.newDirectoryStream(Settings.DIR, TEMP + "*")) { for (Path d : l) if (Files.exists(d.resolve(PID)) && !alive(d)) delete(d); }
        catch (IOException e) { /* no folder yet */ }
    }
    private static boolean alive(Path dir) {
        try { return ProcessHandle.of(Long.parseLong(Files.readString(dir.resolve(PID)).trim())).map(ProcessHandle::isAlive).orElse(false); }
        catch (IOException | NumberFormatException e) { return false; }
    }
    /** Chrome's helper processes can hold files for a moment after it exits. */
    private static synchronized boolean delete(Path dir) {
        for (int i = 0; i < 20 && Files.exists(dir); i++) {
            try (java.util.stream.Stream<Path> s = Files.walk(dir)) {
                for (Path p : s.sorted(Comparator.reverseOrder()).toList()) try { Files.deleteIfExists(p); } catch (IOException e) { /* next round */ }
            } catch (IOException | UncheckedIOException e) { /* next round */ }
            if (Files.exists(dir)) try { Thread.sleep(150); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return false; }
        }
        if (Files.exists(dir)) { Log.add("Could not delete all of " + dir); return false; }
        return true;
    }
}
