package weir;

import java.awt.*;
import java.util.*;
import java.util.List;
import javax.swing.*;
import javax.swing.table.*;

/** Repeats captured requests as another user and without a login, to find missing authorisation. */
final class AccessPanel extends JPanel {
    private static final String[] COLS = {"#", "Method", "URL", "Original", "Other user", "No login", "Other user result", "No login result"};
    private static final class Row {
        final Exchange x;
        Exchange other, none;
        String otherText = "", noneText = "";
        Row(Exchange x) { this.x = x; }
    }
    private final Ui ui;
    private final List<Row> rows = new ArrayList<>();
    private final JTextArea headers = new JTextArea(4, 50);
    private final JTextField remove = new JTextField("Cookie, Authorization", 24);
    private final JButton run = Ui.button("Run", this::run);
    private final JLabel info = new JLabel("Right-click requests in Traffic and choose Send to Access");
    private final MessageView first = new MessageView("Original", false), second = new MessageView("Other user", false), third = new MessageView("No login", false);
    private volatile boolean running;
    private Row shown;
    private final AbstractTableModel model = new AbstractTableModel() {
        public int getRowCount() { return rows.size(); }
        public int getColumnCount() { return COLS.length; }
        @Override public String getColumnName(int c) { return COLS[c]; }
        @Override public Class<?> getColumnClass(int c) { return c == 0 ? Long.class : String.class; }
        public Object getValueAt(int r, int c) {
            Row w = rows.get(r);
            return switch (c) {
                case 0 -> w.x.id; case 1 -> w.x.method; case 2 -> w.x.url(); case 3 -> brief(w.x); case 4 -> brief(w.other); case 5 -> brief(w.none);
                case 6 -> w.otherText; default -> w.noneText;
            };
        }
    };
    private final JTable table = new JTable(model);

    AccessPanel(Ui ui) {
        super(new BorderLayout());
        this.ui = ui;
        Ui.primary(run);
        headers.setFont(Ui.mono());
        headers.putClientProperty("JTextArea.placeholderText", "Cookie: session=...");
        JPanel other = new JPanel(new BorderLayout(0, 4));
        other.add(new JLabel("Other user's headers, one per line, e.g. Cookie: session=..."), BorderLayout.NORTH);
        other.add(new JScrollPane(headers));
        JPanel side = new JPanel(new GridLayout(3, 1));
        side.add(Ui.row(new JLabel("Headers removed for no login"), remove));
        side.add(Ui.row(run, Ui.button("Remove selected", this::drop), Ui.button("Clear", () -> { if (!running) { rows.clear(); model.fireTableDataChanged(); } })));
        side.add(Ui.row(info));
        add(Ui.row(other, side), BorderLayout.NORTH);
        table.setRowHeight(28);
        table.setAutoCreateRowSorter(true);
        int[] w = {45, 70, 380, 110, 110, 110, 150, 150};
        for (int i = 0; i < w.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
        table.setDefaultRenderer(String.class, new DefaultTableCellRenderer() {
            @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean s, boolean f, int r, int c) {
                setForeground(null);
                super.getTableCellRendererComponent(t, v, s, false, r, c);
                if (String.valueOf(v).startsWith("Same")) setForeground(TrafficPanel.statusColor(500));
                return this;
            }
        });
        table.getSelectionModel().addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) select(); });
        for (MessageView v : List.of(first, second, third))
            v.menu(ui, () -> shown == null ? null : target(shown.x), () -> {
                Exchange x = shown == null ? null : v == first ? shown.x : v == second ? shown.other : shown.none;
                return x == null ? null : ui.store.request(x);
            }, () -> Net.GLOBAL);
        JPanel three = new JPanel(new GridLayout(1, 3, 9, 0));
        three.add(first);
        three.add(second);
        three.add(third);
        JSplitPane s = Ui.split(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), three, 0.45);
        s.setDividerLocation(240);
        add(s);
    }
    private static String brief(Exchange x) { return x == null ? "" : !x.error.isEmpty() ? "Error" : x.status + ", " + Ui.size(x.respLen); }
    private static Upstream.Target target(Exchange x) { return new Upstream.Target(x.host, x.port, x.tls, null); }
    void addAll(List<Exchange> l) {
        for (Exchange x : l) if (rows.stream().noneMatch(r -> r.x == x)) rows.add(new Row(x));
        model.fireTableDataChanged();
        info.setText(rows.size() + " requests ready");
    }
    void clear() { running = false; rows.clear(); shown = null; model.fireTableDataChanged(); select(); }
    private void drop() {
        if (running) return;
        List<Row> l = new ArrayList<>();
        for (int r : table.getSelectedRows()) l.add(rows.get(table.convertRowIndexToModel(r)));
        rows.removeAll(l);
        model.fireTableDataChanged();
    }
    private void select() {
        int r = table.getSelectedRow();
        shown = r < 0 ? null : rows.get(table.convertRowIndexToModel(r));
        first.set(shown == null ? new byte[0] : ui.store.response(shown.x), true);
        second.set(shown == null || shown.other == null ? new byte[0] : ui.store.response(shown.other), true);
        third.set(shown == null || shown.none == null ? new byte[0] : ui.store.response(shown.none), true);
    }

    private void run() {
        if (running) { running = false; return; }
        if (rows.isEmpty()) { info.setText("Add requests from Traffic first"); return; }
        List<String> set = Settings.lines(headers.getText()), gone = Arrays.stream(remove.getText().split(",")).map(String::trim).filter(x -> !x.isEmpty()).toList();
        for (String l : set) if (l.indexOf(':') < 1) { info.setText("Not a header: " + l); return; }
        long writes = rows.stream().filter(r -> !r.x.method.matches("GET|HEAD|OPTIONS")).count();
        if (writes > 0 && JOptionPane.showConfirmDialog(ui.frame, writes + " of these requests may change data (POST, PUT, DELETE...).\nThey will really be sent again. Continue?", "Weir", JOptionPane.YES_NO_OPTION) != 0) return;
        List<Row> work = new ArrayList<>(rows);
        Store store = ui.store;
        running = true;
        run.setText("Stop");
        new Thread(() -> {
            int n = 0;
            for (Row r : work) {
                if (!running) break;
                byte[] q = store.request(r.x), base = store.response(r.x);
                if (!set.isEmpty()) { r.other = send(r.x, Craft.withHeaders(q, set, List.of())); r.otherText = verdict(r.x, base, r.other, store.response(r.other)); }
                if (!gone.isEmpty() && running) { r.none = send(r.x, Craft.withHeaders(q, List.of(), gone)); r.noneText = verdict(r.x, base, r.none, store.response(r.none)); }
                int done = ++n;
                SwingUtilities.invokeLater(() -> {
                    int i = rows.indexOf(r);
                    if (i >= 0) model.fireTableRowsUpdated(i, i);
                    if (r == shown) select();
                    info.setText(done + " / " + work.size());
                });
            }
            SwingUtilities.invokeLater(() -> { running = false; run.setText("Run"); });
        }, "access").start();
    }
    private Exchange send(Exchange from, byte[] req) {
        Exchange x = new Exchange();
        x.source = "access";
        try { Fuzzer.record(ui, x, target(from), req, Net.GLOBAL, c -> { }); } catch (Exception e) { /* stored with its error */ }
        return x;
    }
    static String verdict(Exchange a, byte[] ra, Exchange b, byte[] rb) {
        if (!b.error.isEmpty()) return "Error";
        if (b.status == 401 || b.status == 403 || (b.status / 100 == 3 && a.status / 100 != 3)) return "Blocked";
        if (a.status != b.status) return "Different";
        if (a.status >= 400) return "Original failed too"; // proves nothing about access
        byte[] x = Http.decompress(Http.Head.parse(ra), Http.body(ra)), y = Http.decompress(Http.Head.parse(rb), Http.body(rb));
        if (Arrays.equals(x, y)) return "Same as original";
        Set<String> p = words(x), q = words(y), both = new HashSet<>(p);
        both.retainAll(q);
        int union = p.size() + q.size() - both.size();
        return union > 0 && both.size() >= 0.9 * union ? "Same as original (about)" : "Different";
    }
    private static Set<String> words(byte[] d) {
        return new HashSet<>(Arrays.asList(new String(d, 0, Math.min(d.length, 1 << 20), java.nio.charset.StandardCharsets.UTF_8).split("[^\\p{L}\\p{N}]+")));
    }
}
