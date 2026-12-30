package weir;

import java.awt.*;
import java.awt.event.*;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.List;
import javax.swing.*;
import javax.swing.table.*;
import javax.swing.tree.*;

/** Captured traffic: site tree, filterable table and message detail. */
final class TrafficPanel extends JPanel {
    private static final String[] COLS = {"#", "Time", "Method", "Host", "Path", "Status", "Type", "Length", "ms", "Source", "Protocol", "Note"};
    private static final String[] COLOURS = {"None", "Red", "Orange", "Yellow", "Green", "Blue", "Purple"};
    private static final int[] RGB = {0, 0xE05A50, 0xE8954A, 0xE6C84A, 0x6DB56D, 0x5A9BD5, 0xA07CC5};
    private final Ui ui;
    private final List<Exchange> rows = new ArrayList<>();
    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final TableRowSorter<Model> sorter = new TableRowSorter<>(model);
    private final JTextField filter = new JTextField(26);
    private final JCheckBox inBody = new JCheckBox("Search bodies"), scoped = new JCheckBox("In scope only"), noStatic = new JCheckBox("Hide static files", true),
            tools = new JCheckBox("Show tool requests");
    private final JLabel count = new JLabel();
    private final DefaultMutableTreeNode root = new DefaultMutableTreeNode("All sites");
    private final DefaultTreeModel treeModel = new DefaultTreeModel(root);
    private final JTree tree = new JTree(treeModel);
    private final MessageView req = new MessageView("Request", false), resp = new MessageView("Response", false), orig = new MessageView("Original request", false);
    private final JTextArea ws = new JTextArea();
    private final JTabbedPane left = new JTabbedPane();
    private Set<Long> bodyHits;
    private int search;
    private Exchange shown;

    TrafficPanel(Ui ui) {
        super(new BorderLayout());
        this.ui = ui;
        filter.putClientProperty("JTextField.placeholderText", "Filter by URL, status, type, note");
        filter.putClientProperty("JTextField.showClearButton", true);
        filter.getDocument().addDocumentListener(Ui.onEdit(() -> { bodyHits = null; refilter(); }));
        filter.addActionListener(e -> { inBody.setSelected(true); searchBodies(); });
        inBody.addActionListener(e -> searchBodies());
        for (JCheckBox c : List.of(scoped, noStatic, tools)) c.addActionListener(e -> refilter());
        JPanel top = Ui.row(filter, inBody, scoped, noStatic, tools, count);
        count.setEnabled(false);
        table.setRowSorter(sorter);
        table.setShowHorizontalLines(false);
        table.setRowHeight(28);
        int[] w = {45, 95, 85, 225, 165, 75, 125, 80, 50, 80, 95, 110};
        for (int i = 0; i < w.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
        table.setDefaultRenderer(Object.class, new Cell());
        table.setDefaultRenderer(Number.class, new Cell());
        table.getSelectionModel().addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) select(); });
        sorter.setMaxSortKeys(1);
        Ui.popup(table, menu());
        Ui.key(table, KeyStroke.getKeyStroke(KeyEvent.VK_R, Ui.MENU), WHEN_FOCUSED, () -> each(this::toReplay));
        Ui.key(table, KeyStroke.getKeyStroke(KeyEvent.VK_DELETE, 0), WHEN_FOCUSED, this::delete);
        tree.addTreeSelectionListener(e -> refilter());
        ws.setEditable(false);
        java.util.function.Supplier<Upstream.Target> to = () -> shown == null ? null : target(shown);
        req.menu(ui, to, req::get, () -> Net.GLOBAL);
        orig.menu(ui, to, orig::get, () -> Net.GLOBAL);
        resp.menu(ui, to, req::get, () -> Net.GLOBAL);
        Ui.textMenu(ui, ws, m -> { }, m -> { });
        ws.setFont(Ui.mono());
        left.putClientProperty("JTabbedPane.hideTabAreaWithOneTab", true);
        left.addTab("Request", req);
        JSplitPane detail = Ui.split(JSplitPane.HORIZONTAL_SPLIT, left, resp, 0.5);
        JSplitPane right = Ui.split(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), detail, 0.5);
        JSplitPane all = Ui.split(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(tree), right, 0);
        all.setDividerLocation(210);
        right.setDividerLocation(340);
        add(top, BorderLayout.NORTH);
        add(all);
        refilter();
    }

    private final class Model extends AbstractTableModel {
        final SimpleDateFormat time = new SimpleDateFormat("HH:mm:ss");
        public int getRowCount() { return rows.size(); }
        public int getColumnCount() { return COLS.length; }
        @Override public String getColumnName(int c) { return COLS[c]; }
        @Override public Class<?> getColumnClass(int c) { return c == 0 || c == 5 || c == 7 || c == 8 ? Long.class : String.class; }
        public Object getValueAt(int r, int c) {
            Exchange x = rows.get(r);
            return switch (c) {
                case 0 -> x.id;
                case 1 -> time.format(new Date(x.time));
                case 2 -> x.method;
                case 3 -> (x.tls ? "https://" : "http://") + x.host + (x.port == (x.tls ? 443 : 80) ? "" : ":" + x.port);
                case 4 -> x.path;
                case 5 -> (long) x.status;
                case 6 -> x.ws.isEmpty() ? x.mime : "WebSocket (" + x.ws.size() + ")";
                case 7 -> x.respLen;
                case 8 -> x.millis;
                case 9 -> switch (x.source) { case "replay" -> "Replay"; case "fuzz" -> "Fuzz"; case "access" -> "Access"; case "race" -> "Race"; default -> x.edited ? "Edited" : ""; };
                case 10 -> x.protocol;
                default -> x.error.isEmpty() ? x.note : x.note + " [" + x.error + "]";
            };
        }
    }
    static Color statusColor(long s) {
        if (!com.formdev.flatlaf.FlatLaf.isLafDark()) return s >= 500 ? new Color(0xB3362F) : s >= 400 ? new Color(0xA65A12) : s >= 300 ? new Color(0x2F6AA3) : null;
        return s >= 500 ? new Color(0xD9534F) : s >= 400 ? new Color(0xD08A2E) : s >= 300 ? new Color(0x4A90C2) : null;
    }
    private final class Cell extends DefaultTableCellRenderer {
        @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean f, int r, int c) {
            int m = t.convertColumnIndexToModel(c);
            setForeground(null);
            setBackground(null);
            super.getTableCellRendererComponent(t, m == 5 && Long.valueOf(0).equals(v) ? "" : v, sel, false, r, c);
            setToolTipText(m == 10 && !v.equals("") ? String.valueOf(v) : null);
            setHorizontalAlignment(v instanceof Number ? RIGHT : LEFT);
            int mark = rows.get(t.convertRowIndexToModel(r)).colour;
            if (!sel && mark > 0 && mark < RGB.length) {
                Color a = new Color(RGB[mark]), b = t.getBackground();
                setBackground(new Color((a.getRed() * 2 + b.getRed() * 3) / 5, (a.getGreen() * 2 + b.getGreen() * 3) / 5, (a.getBlue() * 2 + b.getBlue() * 3) / 5));
            } else if (!sel) setBackground(null);
            if (!sel) {
                Color k = m == 5 ? statusColor((Long) v) : null;
                setForeground(k != null ? k : t.getForeground());
            }
            return this;
        }
    }

    private boolean visible(Exchange x, String q, String host, String prefix) {
        if (!tools.isSelected() && !x.source.equals("proxy")) return false;
        if (scoped.isSelected() && !ui.cfg.inScope(x.host)) return false;
        if (noStatic.isSelected() && x.isStatic()) return false;
        if (host != null && !(site(x).equals(host) && x.path.startsWith(prefix))) return false;
        if (q.isEmpty() || (bodyHits != null && bodyHits.contains(x.id))) return true;
        return (x.method + " " + x.url() + " " + x.status + " " + x.mime + " " + x.note + " " + x.error).toLowerCase(Locale.ROOT).contains(q);
    }
    private void refilter() {
        String q = filter.getText().toLowerCase(Locale.ROOT).trim();
        TreePath p = tree.getSelectionPath();
        String host = null;
        StringBuilder prefix = new StringBuilder("/");
        if (p != null && p.getPathCount() > 1) {
            host = p.getPathComponent(1).toString();
            for (int i = 2; i < p.getPathCount(); i++) prefix.append(i > 2 ? "/" : "").append(p.getPathComponent(i));
        }
        String h = host, pre = host == null || p.getPathCount() == 2 ? "" : prefix.toString();
        sorter.setRowFilter(new RowFilter<>() {
            @Override public boolean include(Entry<? extends Model, ? extends Integer> e) { return visible(rows.get(e.getIdentifier()), q, h, pre); }
        });
        counts();
    }
    private void counts() { count.setText(table.getRowCount() + " / " + rows.size()); }

    private void searchBodies() {
        bodyHits = null;
        String q = filter.getText().toLowerCase(Locale.ROOT).trim();
        int id = ++search;
        if (!inBody.isSelected() || q.isEmpty()) { refilter(); return; }
        List<Exchange> list = new ArrayList<>(rows);
        Store s = ui.store;
        count.setText("Searching...");
        new SwingWorker<Set<Long>, Void>() {
            @Override protected Set<Long> doInBackground() {
                Set<Long> hits = new HashSet<>();
                for (Exchange x : list) {
                    if (id != search) break;
                    if (MessageView.display(s.request(x), false, false).toLowerCase(Locale.ROOT).contains(q)
                            || MessageView.display(s.response(x), true, false).toLowerCase(Locale.ROOT).contains(q)) hits.add(x.id);
                }
                return hits;
            }
            @Override protected void done() {
                if (id != search || !filter.getText().toLowerCase(Locale.ROOT).trim().equals(q)) return;
                try { bodyHits = get(); } catch (Exception e) { Log.add("Search failed: " + e.getMessage()); }
                refilter();
            }
        }.execute();
    }

    void reload() {
        rows.clear();
        root.removeAllChildren();
        shown = null;
        for (Exchange x : ui.store.list()) { rows.add(x); addTree(x); }
        treeModel.reload();
        model.fireTableDataChanged();
        select();
        counts();
    }
    void added(Exchange x) {
        rows.add(x);
        addTree(x);
        model.fireTableRowsInserted(rows.size() - 1, rows.size() - 1);
        counts();
    }
    void changed(Exchange x) {
        int i = rows.indexOf(x);
        if (i < 0) return;
        if (x.deleted) { rows.remove(i); model.fireTableRowsDeleted(i, i); }
        else model.fireTableRowsUpdated(i, i);
        if (x == shown && !x.ws.isEmpty()) showWs(x);
        counts();
    }
    static String site(Exchange x) { return (x.tls ? "https://" : "http://") + x.host + (x.port == (x.tls ? 443 : 80) ? "" : ":" + x.port); }
    private void addTree(Exchange x) {
        if (!x.source.equals("proxy")) return;
        DefaultMutableTreeNode n = child(root, site(x));
        String p = x.path;
        int q = p.indexOf('?');
        String[] seg = (q < 0 ? p : p.substring(0, q)).split("/");
        for (int i = 1; i < seg.length && i < 6; i++) {
            if (seg[i].isEmpty() || n.getChildCount() > 300) break;
            n = child(n, seg[i]);
        }
        if (root.getChildCount() == 1) tree.expandRow(0);
    }
    private DefaultMutableTreeNode child(DefaultMutableTreeNode n, String name) {
        int i = 0;
        for (; i < n.getChildCount(); i++) {
            DefaultMutableTreeNode c = (DefaultMutableTreeNode) n.getChildAt(i);
            int k = c.toString().compareTo(name);
            if (k == 0) return c;
            if (k > 0) break;
        }
        DefaultMutableTreeNode c = new DefaultMutableTreeNode(name);
        treeModel.insertNodeInto(c, n, i);
        return c;
    }

    private void select() {
        int r = table.getSelectedRow();
        Exchange x = r < 0 ? null : rows.get(table.convertRowIndexToModel(r));
        if (x == shown && x != null) return;
        shown = x;
        while (left.getTabCount() > 1) left.removeTabAt(1);
        if (x == null) { req.set(new byte[0], false); resp.set(new byte[0], true); return; }
        req.set(ui.store.request(x), false);
        resp.set(ui.store.response(x), true);
        if (x.edited) { orig.set(ui.store.original(x), false); left.addTab("Original", orig); }
        if (x.status == 101) { left.addTab("WebSocket", new JScrollPane(ws)); showWs(x); left.setSelectedIndex(left.getTabCount() - 1); }
    }
    private void showWs(Exchange x) {
        StringBuilder b = new StringBuilder();
        SimpleDateFormat f = new SimpleDateFormat("HH:mm:ss.SSS");
        List<long[]> l;
        synchronized (x.ws) { l = new ArrayList<>(x.ws); }
        if (l.size() > 500) { b.append("[Showing the last 500 messages]\n"); l = l.subList(l.size() - 500, l.size()); }
        for (long[] m : l) {
            byte[] d = ui.store.bytes(m[0], (int) Math.min(m[1], 16384));
            String t = m[3] == 8 ? "[close]" : m[3] == 9 ? "[ping]" : m[3] == 10 ? "[pong]" : TextCodec.strictUtf8(d);
            b.append(f.format(new Date(m[4]))).append(m[2] == 1 ? "  → " : "  ← ").append(t != null ? t : "\n" + MessageView.hex(d)).append('\n');
        }
        ws.setText(b.toString());
    }

    private void each(java.util.function.Consumer<Exchange> c) { for (Exchange x : selected()) c.accept(x); }
    private List<Exchange> selected() {
        List<Exchange> l = new ArrayList<>();
        for (int r : table.getSelectedRows()) l.add(rows.get(table.convertRowIndexToModel(r)));
        return l;
    }
    private static Upstream.Target target(Exchange x) { return new Upstream.Target(x.host, x.port, x.tls, null); }
    private void toReplay(Exchange x) { ui.replay.open(target(x), ui.store.request(x)); ui.show("Replay"); }
    private void delete() { each(x -> ui.store.annotate(x, x.note, true)); }

    private JPopupMenu menu() {
        JPopupMenu m = new JPopupMenu();
        Ui.item(m, "Send to Replay", 0, () -> each(this::toReplay));
        Ui.item(m, "Send to Fuzz", 0, () -> { for (Exchange x : selected()) { ui.fuzz.load(target(x), ui.store.request(x)); ui.show("Fuzz"); break; } });
        Ui.item(m, "Send to Access", 0, () -> { ui.access.addAll(selected()); ui.show("Access"); });
        Ui.item(m, "Compare responses (A, then B)", 0, () -> { each(x -> ui.diff.push(MessageView.display(ui.store.response(x), true, true))); ui.show("Compare"); });
        m.addSeparator();
        Ui.item(m, "Add host to scope", 0, () -> {
            LinkedHashSet<String> s = new LinkedHashSet<>(ui.cfg.scope);
            each(x -> s.add(x.host));
            ui.cfg.scope = List.copyOf(s);
            ui.cfg.save();
            Log.add("Scope: " + String.join(", ", s));
            refilter();
        });
        JMenu mark = new JMenu("Colour");
        for (int i = 0; i < COLOURS.length; i++) {
            int c = i;
            Ui.item(mark, COLOURS[i], 0, () -> each(x -> { x.colour = c; ui.store.annotate(x, x.note, false); }));
        }
        m.add(mark);
        Ui.item(m, "Note...", 0, () -> {
            List<Exchange> l = selected();
            if (l.isEmpty()) return;
            String n = (String) JOptionPane.showInputDialog(this, "Note", "Weir", JOptionPane.PLAIN_MESSAGE, null, null, l.get(0).note);
            if (n != null) l.forEach(x -> ui.store.annotate(x, n, false));
        });
        m.addSeparator();
        Ui.item(m, "Copy URL", 0, () -> Ui.copy(String.join("\n", selected().stream().map(Exchange::url).toList())));
        Ui.item(m, "Copy as curl (bash)", 0, () -> Ui.copy(String.join("\n", selected().stream().map(x -> curl(x, ui.store.request(x))).toList())));
        Ui.item(m, "Export request...", 0, () -> selected().stream().findFirst().ifPresent(x -> ui.export("request-" + x.id + ".txt", ui.store.request(x))));
        Ui.item(m, "Export response body...", 0, () -> selected().stream().findFirst().ifPresent(x -> {
            byte[] d = ui.store.response(x);
            ui.export("response-" + x.id + ".bin", Http.decompress(Http.Head.parse(d), Http.body(d)));
        }));
        m.addSeparator();
        Ui.item(m, "Delete", 0, this::delete);
        return m;
    }
    static String curl(Exchange x, byte[] req) {
        Http.Head h = Http.Head.parse(req);
        StringBuilder b = new StringBuilder("curl -k --path-as-is -X ").append(q(h.part(0))).append(' ').append(q(x.url()));
        if (h.part(2).startsWith("HTTP/2")) b.append(" --http2");
        else if (h.part(2).equals("HTTP/1.0")) b.append(" --http1.0");
        for (String l : h.lines) if (!l.toLowerCase(Locale.ROOT).startsWith("content-length:")) b.append(" -H ").append(q(l));
        byte[] body = Http.body(req);
        if (body.length > 0) {
            String s = TextCodec.strictUtf8(body);
            if (s != null && s.indexOf(0) < 0) b.append(" --data-raw ").append(q(s));
            else b.append(" --data-binary @<(echo ").append(Base64.getEncoder().encodeToString(body)).append(" | base64 -d)");
        }
        return b.toString();
    }
    private static String q(String s) { return "'" + s.replace("'", "'\\''") + "'"; }
}
