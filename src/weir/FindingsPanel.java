package weir;

import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.*;
import java.util.List;
import java.util.concurrent.*;
import javax.swing.*;
import javax.swing.table.*;

/** Results of the passive checks and TLS scans, grouped per site, with evidence and an HTML report. */
final class FindingsPanel extends JPanel {
    private static final int MAX_EVIDENCE = 200;
    private record Proof(Exchange x, String text) { }
    private static final class Group {
        final String site, level, title, advice;
        final List<Proof> proofs = new ArrayList<>();
        final Set<String> seen = new HashSet<>();
        Group(String s, Checks.Hit h) { site = s; level = h.level(); title = h.title(); advice = h.advice(); }
        String key() { return site + "\t" + title; }
    }
    private final Ui ui;
    private final Map<String, Group> groups = new LinkedHashMap<>();
    private final Set<String> ignored = new LinkedHashSet<>();
    private List<Group> shown = List.of();
    private final JCheckBox scoped = new JCheckBox("In scope only"), showIgnored = new JCheckBox("Show ignored");
    private final JLabel count = new JLabel();
    private final JTextArea detail = new JTextArea();
    private final DefaultListModel<Proof> proofs = new DefaultListModel<>();
    private final JList<Proof> proofList = new JList<>(proofs);
    private final MessageView req = new MessageView("Request", false), resp = new MessageView("Response", false);
    private Exchange current;
    private volatile int generation;
    private final javax.swing.Timer refresh = new javax.swing.Timer(400, e -> refreshList());
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "checks");
        t.setDaemon(true);
        return t;
    });
    private final AbstractTableModel model = new AbstractTableModel() {
        public int getRowCount() { return shown.size(); }
        public int getColumnCount() { return 4; }
        @Override public String getColumnName(int c) { return new String[]{"Severity", "Finding", "Site", "Evidence"}[c]; }
        @Override public Class<?> getColumnClass(int c) { return c == 3 ? Integer.class : String.class; }
        public Object getValueAt(int r, int c) {
            Group g = shown.get(r);
            return c == 0 ? g.level : c == 1 ? g.title + (ignored.contains(g.key()) ? " (ignored)" : "") : c == 2 ? g.site : (Object) g.proofs.size();
        }
    };
    private final JTable table = new JTable(model);

    FindingsPanel(Ui ui) {
        super(new BorderLayout());
        this.ui = ui;
        refresh.setRepeats(false);
        JButton report = Ui.button("Export report...", this::report);
        Ui.primary(report);
        scoped.addActionListener(e -> refreshList());
        showIgnored.addActionListener(e -> refreshList());
        count.setEnabled(false);
        add(Ui.row(report, Ui.button("Scan TLS...", () -> scanTls(null)), Ui.button("Ignore / restore", this::ignore), scoped, showIgnored, count), BorderLayout.NORTH);
        table.setRowHeight(28);
        int[] w = {80, 330, 260, 80};
        for (int i = 0; i < w.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
        table.getColumnModel().getColumn(0).setCellRenderer(new DefaultTableCellRenderer() {
            @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean s, boolean f, int r, int c) {
                setForeground(null);
                super.getTableCellRendererComponent(t, v, s, false, r, c);
                Color k = TrafficPanel.statusColor("High".equals(v) ? 500 : "Medium".equals(v) ? 400 : "Low".equals(v) ? 300 : 200);
                if (k != null) setForeground(k);
                setFont(getFont().deriveFont("High".equals(v) || "Medium".equals(v) ? Font.BOLD : Font.PLAIN));
                return this;
            }
        });
        table.getSelectionModel().addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) select(); });
        detail.setEditable(false);
        detail.setLineWrap(true);
        detail.setWrapStyleWord(true);
        detail.setMargin(new Insets(8, 10, 8, 10));
        proofList.setCellRenderer(new DefaultListCellRenderer() {
            @Override public Component getListCellRendererComponent(JList<?> l, Object v, int i, boolean s, boolean f) {
                Proof p = (Proof) v;
                return super.getListCellRendererComponent(l, p.x == null ? p.text : p.x.method + " " + p.x.path + "   " + p.text, i, s, false);
            }
        });
        proofList.addListSelectionListener(e -> {
            Proof p = proofList.getSelectedValue();
            if (e.getValueIsAdjusting() || p == null) return;
            current = p.x;
            req.set(p.x == null ? new byte[0] : ui.store.request(p.x), false);
            resp.set(p.x == null ? new byte[0] : ui.store.response(p.x), true);
        });
        java.util.function.Supplier<Upstream.Target> to = () -> current == null ? null : new Upstream.Target(current.host, current.port, current.tls, null);
        req.menu(ui, to, req::get, () -> Net.GLOBAL);
        resp.menu(ui, to, req::get, () -> Net.GLOBAL);
        JSplitPane right = Ui.split(JSplitPane.VERTICAL_SPLIT, new JScrollPane(detail), new JScrollPane(proofList), 0.4);
        right.setDividerLocation(120);
        JSplitPane top = Ui.split(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(table), right, 0.6);
        top.setDividerLocation(740);
        JSplitPane all = Ui.split(JSplitPane.VERTICAL_SPLIT, top, Ui.split(JSplitPane.HORIZONTAL_SPLIT, req, resp, 0.5), 0.45);
        all.setDividerLocation(310);
        add(all);
        refreshList();
    }

    /** Starts over for the current project. */
    void reload() {
        int g = ++generation;
        groups.clear();
        ignored.clear();
        byte[] s = ui.store.state("ignored");
        if (s != null) ignored.addAll(new String(s, StandardCharsets.UTF_8).lines().toList());
        Store st = ui.store;
        for (Exchange x : st.list()) queue(x, st, g);
        refreshList();
    }
    void added(Exchange x) { queue(x, ui.store, generation); }
    private void queue(Exchange x, Store st, int g) {
        if (!x.source.equals("proxy") && !x.source.equals("replay")) return;
        worker.execute(() -> {
            if (g != generation) return;
            List<Checks.Hit> hits;
            try { hits = Checks.run(x, st.request(x), st.response(x)); }
            catch (RuntimeException e) { Log.add("Check failed on " + x.url() + ": " + e); return; }
            if (!hits.isEmpty()) SwingUtilities.invokeLater(() -> { if (g == generation) for (Checks.Hit h : hits) put(TrafficPanel.site(x), h, x); });
        });
    }
    private void put(String site, Checks.Hit h, Exchange x) {
        Group g = groups.computeIfAbsent(site + "\t" + h.title(), k -> new Group(site, h));
        String id = (x == null ? "" : x.method + x.path.replaceAll("\\?.*", "")) + "\t" + h.evidence();
        if (g.proofs.size() < MAX_EVIDENCE && g.seen.add(id)) g.proofs.add(new Proof(x, h.evidence()));
        if (!refresh.isRunning()) refresh.start();
    }
    private List<Group> visible(boolean withIgnored) {
        List<Group> l = new ArrayList<>();
        for (Group g : groups.values()) {
            String host = g.site.replaceFirst("^\\w+://", "").replaceFirst(":\\d+$", "");
            if ((!scoped.isSelected() || ui.cfg.inScope(host)) && (withIgnored || !ignored.contains(g.key()))) l.add(g);
        }
        l.sort(Comparator.comparingInt((Group g) -> Checks.LEVELS.indexOf(g.level)).thenComparing(g -> g.title).thenComparing(g -> g.site));
        return l;
    }
    private Group selected() { int r = table.getSelectedRow(); return r < 0 || r >= shown.size() ? null : shown.get(r); }
    private void refreshList() {
        Group g = selected();
        shown = visible(showIgnored.isSelected());
        model.fireTableDataChanged();
        int i = shown.indexOf(g);
        if (i >= 0) table.setRowSelectionInterval(i, i);
        StringJoiner j = new StringJoiner("   ");
        for (String l : Checks.LEVELS) j.add(l + " " + shown.stream().filter(x -> x.level.equals(l)).count());
        count.setText(j.toString());
    }
    private void select() {
        Group g = selected();
        if (g == null) { detail.setText(""); proofs.clear(); return; }
        String t = g.title + "\n\n" + g.advice;
        if (detail.getText().equals(t) && proofs.size() == g.proofs.size() && !proofs.isEmpty() && proofs.get(0) == g.proofs.get(0)) return;
        detail.setText(t);
        detail.setCaretPosition(0);
        proofs.clear();
        g.proofs.forEach(proofs::addElement);
        proofList.setSelectedIndex(0);
    }
    private void ignore() {
        Group g = selected();
        if (g == null) return;
        if (!ignored.remove(g.key())) ignored.add(g.key());
        ui.store.state("ignored", String.join("\n", ignored).getBytes(StandardCharsets.UTF_8));
        refreshList();
    }

    void scanTls(Upstream.Target given) {
        Upstream.Target t = given;
        if (t == null) {
            String s = JOptionPane.showInputDialog(ui.frame, "Host and port to scan, e.g. example.com:443", current == null ? "" : current.host + ":" + (current.tls ? current.port : 443));
            if (s == null || s.isBlank()) return;
            try {
                ProxyServer.HostPort hp = ProxyServer.hostPort(s.trim().replaceFirst("^https?://", "").replaceFirst("/.*", ""), 443);
                t = new Upstream.Target(hp.host(), hp.port(), true, null);
            } catch (java.io.IOException e) { ui.error(e.getMessage()); return; }
        }
        Upstream.Target to = t;
        JDialog d = new JDialog(ui.frame, "TLS scan: " + t.host() + ":" + t.port(), false);
        JTextArea a = new JTextArea("Scanning...");
        a.setEditable(false);
        a.setFont(Ui.mono());
        a.setMargin(new Insets(8, 10, 8, 10));
        JLabel p = new JLabel(" ");
        boolean[] stop = new boolean[1];
        JButton b = Ui.button("Stop", () -> stop[0] = true);
        d.add(new JScrollPane(a));
        d.add(Ui.row(b, Ui.button("Copy", () -> Ui.copy(a.getText())), p), BorderLayout.SOUTH);
        d.setSize(780, 620);
        d.setLocationRelativeTo(ui.frame);
        d.addWindowListener(new java.awt.event.WindowAdapter() { @Override public void windowClosing(java.awt.event.WindowEvent e) { stop[0] = true; } });
        d.setVisible(true);
        int g = generation;
        new SwingWorker<TlsScan.Result, String>() {
            @Override protected TlsScan.Result doInBackground() throws Exception { return TlsScan.run(ui.up, to, s -> publish(s), () -> stop[0]); }
            @Override protected void process(List<String> l) { p.setText(l.get(l.size() - 1)); }
            @Override protected void done() {
                b.setEnabled(false);
                try {
                    TlsScan.Result r = get();
                    a.setText(r.report);
                    a.setCaretPosition(0);
                    p.setText(r.hits.size() + " findings added");
                    String site = "https://" + to.host() + (to.port() == 443 ? "" : ":" + to.port());
                    if (g == generation) for (Checks.Hit h : r.hits) put(site, h, null);
                } catch (Exception e) {
                    a.setText("Scan failed: " + (e.getCause() != null ? e.getCause().getMessage() : e.getMessage()));
                    p.setText(" ");
                }
            }
        }.execute();
    }

    private void report() {
        List<Group> l = visible(false);
        if (l.isEmpty()) { ui.error("There are no findings to export"); return; }
        ui.export("weir-report.html", html(l).getBytes(StandardCharsets.UTF_8));
    }
    String reportHtml() { return html(visible(false)); }
    private static String html(List<Group> l) {
        StringBuilder b = new StringBuilder("""
                <!DOCTYPE html><html lang="en"><meta charset="utf-8"><title>Security findings</title><style>
                body{font:15px/1.55 system-ui,"Microsoft JhengHei",sans-serif;color:#3a342a;background:#f7f2e6;max-width:60em;margin:2.5em auto;padding:0 1.2em}
                section{background:#fffdf8;border:1px solid #ddd3be;border-radius:10px;padding:1em 1.3em;margin:1em 0;break-inside:avoid}
                h2{font-size:1.1em;margin:0 0 .3em}.l{font-weight:700;margin-right:.5em}.High{color:#b3362f}.Medium{color:#a65a12}.Low{color:#2f6aa3}
                table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.3em .6em;border-top:1px solid #ddd3be;overflow-wrap:anywhere;vertical-align:top}
                </style><h1>Security findings</h1>""");
        b.append("<p>").append(LocalDate.now()).append(". These come from automated checks. Confirm each one before you report it.</p><p>");
        for (String s : Checks.LEVELS) b.append("<span class=\"l ").append(s).append("\">").append(s).append(' ').append(l.stream().filter(g -> g.level.equals(s)).count()).append("</span> ");
        b.append("</p>");
        for (Group g : l) {
            b.append("<section><h2><span class=\"l ").append(g.level).append("\">").append(g.level).append("</span>").append(Craft.html(g.title)).append("</h2><div>")
                    .append(Craft.html(g.site)).append("</div><p>").append(Craft.html(g.advice)).append("</p><table><tr><th>Request<th>Evidence");
            for (Proof p : g.proofs.subList(0, Math.min(30, g.proofs.size())))
                b.append("<tr><td>").append(p.x == null ? "TLS scan" : Craft.html(p.x.method + " " + p.x.path)).append("<td>").append(Craft.html(p.text));
            b.append("</table>");
            if (g.proofs.size() > 30) b.append("<p>").append(g.proofs.size() - 30).append(" more not shown.</p>");
            b.append("</section>");
        }
        return b.append("</html>").toString();
    }
}
