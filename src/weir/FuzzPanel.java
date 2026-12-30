package weir;

import java.awt.*;
import java.nio.file.Files;
import java.util.*;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.*;
import javax.swing.*;
import javax.swing.table.*;

/** Sends many variants of one request and tabulates the differences. */
final class FuzzPanel extends JPanel {
    private static final String[] COLS = {"#", "Payload", "Status", "Length", "ms", "Match", "Extract"};
    private record Row(long n, String payload, Exchange x, boolean match, String extract) { }
    private final Ui ui;
    private final Ui.TargetBar target = new Ui.TargetBar();
    private final JTextArea template = new JTextArea();
    private final JComboBox<Fuzzer.Mode> mode = new JComboBox<>(Fuzzer.Mode.values());
    private final JTabbedPane lists = new JTabbedPane();
    private final JComboBox<String> encode = new JComboBox<>(new String[]{"No encoding", "URL encode", "Base64", "MD5", "SHA-256"});
    private final JSpinner threads = new JSpinner(new SpinnerNumberModel(5, 1, 100, 1)), delay = new JSpinner(new SpinnerNumberModel(0, 0, 60000, 50));
    private final JTextField match = new JTextField(22), extract = new JTextField(22);
    private final JButton start = Ui.button("Start", this::start);
    private final JLabel info = new JLabel(" ");
    private final List<Row> rows = new ArrayList<>();
    private final MessageView req = new MessageView("Request", false), resp = new MessageView("Response", false);
    private final AbstractTableModel model = new AbstractTableModel() {
        public int getRowCount() { return rows.size(); }
        public int getColumnCount() { return COLS.length; }
        @Override public String getColumnName(int c) { return COLS[c]; }
        @Override public Class<?> getColumnClass(int c) { return c == 0 || (c >= 2 && c <= 4) ? Long.class : String.class; }
        public Object getValueAt(int r, int c) {
            Row w = rows.get(r);
            return switch (c) {
                case 0 -> w.n; case 1 -> w.payload; case 2 -> (long) w.x.status; case 3 -> w.x.respLen; case 4 -> w.x.millis;
                case 5 -> w.match ? "✓" : ""; default -> w.x.error.isEmpty() ? w.extract : "Error: " + w.x.error;
            };
        }
    };
    private final JTable table = new JTable(model);
    private volatile boolean running;
    private Upstream.Target shown;
    private boolean utf8 = true, crlfBody;

    FuzzPanel(Ui ui) {
        super(new BorderLayout());
        this.ui = ui;
        template.setFont(Ui.mono());
        template.setMargin(new Insets(6, 8, 6, 8));
        template.setLineWrap(true);
        JPanel edit = new JPanel(new BorderLayout());
        JPanel head = new JPanel(new GridLayout(2, 1));
        head.add(target);
        head.add(Ui.row(Ui.button("Mark selection «»", this::mark), Ui.button("Clear marks", () -> template.setText(template.getText().replaceAll("[«»]", "")))));
        edit.add(head, BorderLayout.NORTH);
        edit.add(new JScrollPane(template));
        for (int i = 1; i <= 4; i++) lists.addTab("List " + i, new JScrollPane(new JTextArea()));
        JPanel opts = new JPanel();
        opts.setLayout(new BoxLayout(opts, BoxLayout.Y_AXIS));
        Ui.primary(start);
        opts.add(Ui.row(start, mode));
        opts.add(Ui.row(new JLabel("Payload"), encode, Ui.button("Load file...", this::loadFile), Ui.button("Number range...", this::numbers)));
        opts.add(Ui.row(new JLabel("Threads"), threads, new JLabel("Delay ms"), delay));
        opts.add(Ui.row(new JLabel("Match (regex)"), match));
        opts.add(Ui.row(new JLabel("Extract (regex)"), extract));
        for (Component c : opts.getComponents()) ((JPanel) c).setAlignmentX(0);
        JPanel side = new JPanel(new BorderLayout());
        side.add(opts, BorderLayout.NORTH);
        side.add(lists);
        table.setAutoCreateRowSorter(true);
        table.setRowHeight(28);
        int[] w = {45, 190, 75, 80, 55, 75, 100};
        for (int i = 0; i < w.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
        table.getSelectionModel().addListSelectionListener(e -> {
            int r = table.getSelectedRow();
            if (e.getValueIsAdjusting() || r < 0) return;
            Exchange x = rows.get(table.convertRowIndexToModel(r)).x;
            shown = new Upstream.Target(x.host, x.port, x.tls, null);
            req.set(ui.store.request(x), false);
            resp.set(ui.store.response(x), true);
        });
        req.menu(ui, () -> shown, req::get, () -> Net.GLOBAL);
        resp.menu(ui, () -> shown, req::get, () -> Net.GLOBAL);
        Ui.textMenu(ui, template, m -> {
            Ui.item(m, "Mark selection «»", 0, this::mark).setEnabled(template.getSelectionStart() != template.getSelectionEnd());
            Ui.item(m, "Send to Replay", 0, () -> { ui.replay.open(target.get(), bytes(template.getText().replaceAll("[«»]", ""), utf8, crlfBody)); ui.show("Replay"); });
        }, m -> { });
        JSplitPane top = Ui.split(JSplitPane.HORIZONTAL_SPLIT, edit, side, 0.6);
        JTabbedPane detail = new JTabbedPane();
        detail.addTab("Response", resp);
        detail.addTab("Request", req);
        JSplitPane bottom = Ui.split(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(table), detail, 0.5);
        JSplitPane all = Ui.split(JSplitPane.VERTICAL_SPLIT, top, bottom, 0.5);
        all.setDividerLocation(370);
        bottom.setDividerLocation(620);
        add(all);
        info.setBorder(BorderFactory.createEmptyBorder(3, 10, 3, 10));
        add(info, BorderLayout.SOUTH);
        load(new Upstream.Target("example.com", 443, true, null), "GET /item?id=«1» HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
    void load(Upstream.Target t, byte[] r) {
        target.set(t);
        utf8 = TextCodec.strictUtf8(r) != null;
        template.setText(new TextCodec(r).text);
        template.setCaretPosition(0);
        crlfBody = Http.Head.parse(r).has("Content-Type", "multipart/");
    }
    private void mark() {
        int a = template.getSelectionStart(), b = template.getSelectionEnd();
        if (a == b) { info.setText("Select the text to replace in the request first"); return; }
        template.insert("»", b);
        template.insert("«", a);
    }
    private JTextArea current() { return (JTextArea) ((JScrollPane) lists.getSelectedComponent()).getViewport().getView(); }
    private void loadFile() {
        JFileChooser c = new JFileChooser();
        if (c.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        try {
            byte[] d = Files.readAllBytes(c.getSelectedFile().toPath());
            String s = TextCodec.strictUtf8(d);
            current().setText((s != null ? s : new String(d, java.nio.charset.StandardCharsets.ISO_8859_1)).replace("\r\n", "\n"));
        } catch (java.io.IOException e) { ui.error("Could not read file: " + e.getMessage()); }
    }
    private void numbers() {
        String s = JOptionPane.showInputDialog(this, "Start-end, optionally with zero-padded width, e.g. 1-100 or 0-9999:4");
        if (s == null) return;
        Matcher m = Pattern.compile("\\s*(\\d{1,9})\\s*-\\s*(\\d{1,9})(?::(\\d{1,2}))?\\s*").matcher(s);
        if (!m.matches()) { ui.error("Invalid format"); return; }
        int a = Integer.parseInt(m.group(1)), b = Integer.parseInt(m.group(2));
        if (b < a || b - a >= 1_000_000) { ui.error("The range must be ascending, with at most 1,000,000 values"); return; }
        String f = m.group(3) == null ? "%d" : "%0" + Math.max(1, Integer.parseInt(m.group(3))) + "d";
        StringBuilder o = new StringBuilder();
        for (int i = a; i <= b; i++) o.append(String.format(f, i)).append('\n');
        current().setText(o.toString());
    }

    private void start() {
        if (running) { running = false; return; }
        Fuzzer f = new Fuzzer(template.getText());
        Fuzzer.Mode m = (Fuzzer.Mode) mode.getSelectedItem();
        List<List<String>> ls = new ArrayList<>();
        String enc = (String) encode.getSelectedItem();
        for (Component c : lists.getComponents())
            if (c instanceof JScrollPane s) {
                String t = ((JTextArea) s.getViewport().getView()).getText();
                ls.add(t.isEmpty() ? List.of() : t.lines().map(x -> Fuzzer.encode(enc, x)).toList());
            }
        Pattern pm, pe;
        try {
            pm = match.getText().isEmpty() ? null : Pattern.compile(match.getText());
            pe = extract.getText().isEmpty() ? null : Pattern.compile(extract.getText());
        } catch (PatternSyntaxException e) { info.setText("Regex error: " + e.getDescription()); return; }
        long total = f.count(m, ls);
        if (total == 0) { info.setText("Mark positions with «» (up to 4 lists) and fill in the matching lists"); return; }
        Upstream.Target t = target.get();
        if (total > 10000 && JOptionPane.showConfirmDialog(this, "Target: " + t.host() + "\nRequests to send: " + total + "\n\nContinue?", "Weir", JOptionPane.YES_NO_OPTION) != 0) return;
        rows.clear();
        model.fireTableDataChanged();
        running = true;
        start.setText("Stop");
        int nThreads = (Integer) threads.getValue(), wait = (Integer) delay.getValue();
        boolean u = utf8, crlf = crlfBody;
        AtomicLong next = new AtomicLong();
        CountDownLatch done = new CountDownLatch(nThreads);
        for (int k = 0; k < nThreads; k++) {
            Thread th = new Thread(() -> {
                try {
                    long i;
                    while (running && (i = next.getAndIncrement()) < total) {
                        Row r = one(f, m, ls, i, t, pm, pe, u, crlf);
                        SwingUtilities.invokeLater(() -> {
                            rows.add(r);
                            model.fireTableRowsInserted(rows.size() - 1, rows.size() - 1);
                            info.setText(rows.size() + " / " + total);
                        });
                        if (wait > 0) Thread.sleep(wait);
                    }
                } catch (InterruptedException e) { /* stop */ }
                finally { done.countDown(); }
            }, "fuzz-" + k);
            th.setDaemon(true);
            th.start();
        }
        new Thread(() -> {
            try { done.await(); } catch (InterruptedException e) { return; }
            SwingUtilities.invokeLater(() -> {
                info.setText((running ? "Done " : "Stopped ") + rows.size() + " / " + total);
                running = false;
                start.setText("Start");
            });
        }).start();
    }
    private Row one(Fuzzer f, Fuzzer.Mode m, List<List<String>> ls, long i, Upstream.Target t, Pattern pm, Pattern pe, boolean utf8, boolean crlf) {
        String[] v = f.values(m, ls, i);
        StringJoiner label = new StringJoiner(" | ");
        for (int k = 0; k < v.length; k++) if (v[k] != null) label.add(m == Fuzzer.Mode.EACH && v.length > 1 ? "[" + (k + 1) + "] " + v[k] : v[k]);
        Exchange x = new Exchange();
        x.source = "fuzz";
        boolean hit = false;
        String ext = "";
        try {
            Upstream.Result r = Fuzzer.record(ui, x, t, bytes(f.build(v), utf8, crlf), Net.GLOBAL, c -> { });
            if (pm != null || pe != null) {
                String s = MessageView.display(r.response, true, false);
                hit = pm != null && pm.matcher(s).find();
                Matcher e = pe == null ? null : pe.matcher(s);
                if (e != null && e.find()) ext = e.groupCount() > 0 ? String.valueOf(e.group(1)) : e.group();
            }
        } catch (Exception e) { if (x.error.isEmpty()) x.error = String.valueOf(e.getMessage()); }
        return new Row(i + 1, label.toString(), x, hit, ext);
    }
    static byte[] bytes(String s, boolean utf8, boolean crlf) {
        int i = s.indexOf("\n\n");
        String head = i < 0 ? s.stripTrailing() + "\n\n" : s.substring(0, i + 2), body = i < 0 ? "" : s.substring(i + 2);
        if (crlf && body.indexOf(TextCodec.CR) < 0) body = body.replace("\n", "\r\n");
        return Http.fixContentLength(TextCodec.toBytes((head.replace("\n", "\r\n") + body).replace(TextCodec.CR, '\r'), utf8));
    }
}
