package weir;

import java.awt.*;
import java.awt.event.*;
import java.nio.charset.*;
import java.util.*;
import java.util.function.Supplier;
import javax.swing.*;
import javax.swing.text.*;
import javax.swing.undo.UndoManager;

/** Shows one HTTP message as raw text, formatted text or hex. Only the raw text is editable. */
final class MessageView extends JPanel {
    private static final int CAP = 512 * 1024;
    private final JTextArea area = new JTextArea();
    private final JToggleButton[] modes = {new JToggleButton("Raw"), new JToggleButton("Pretty"), new JToggleButton("Hex"), new JToggleButton("Params")};
    private final CardLayout cards = new CardLayout();
    private final JPanel center = new JPanel(cards);
    private java.util.List<Params.Param> params = java.util.List.of();
    private final JTextField find = new JTextField(14);
    private final JLabel info = new JLabel();
    private final UndoManager undo = new UndoManager();
    private final boolean editable;
    private byte[] data = new byte[0];
    private boolean response;
    private TextCodec codec = new TextCodec(data);
    private int mode;

    private final JTable params_;
    private final javax.swing.table.AbstractTableModel paramModel = new javax.swing.table.AbstractTableModel() {
        public int getRowCount() { return params.size(); }
        public int getColumnCount() { return 3; }
        @Override public String getColumnName(int c) { return new String[]{"In", "Name", MessageView.this.editable && !response ? "Value (double-click to edit)" : "Value"}[c]; }
        @Override public boolean isCellEditable(int r, int c) { return c == 2 && MessageView.this.editable && !response; }
        public Object getValueAt(int r, int c) {
            Params.Param p = params.get(r);
            return c == 0 ? p.kind().name().charAt(0) + p.kind().name().substring(1).toLowerCase(Locale.ROOT) : c == 1 ? p.name() : p.value();
        }
        @Override public void setValueAt(Object v, int r, int c) {
            if (r >= params.size() || params.get(r).value().equals(v)) return;
            data = Params.replace(data, params.get(r), String.valueOf(v));
            codec = new TextCodec(data);
            params = Params.parse(data, false);
            fireTableDataChanged();
        }
    };

    MessageView(String title, boolean editable) {
        super(new BorderLayout());
        this.editable = editable;
        area.setFont(Ui.mono());
        area.setTabSize(4);
        area.setMargin(new Insets(6, 8, 6, 8));
        JToolBar bar = new JToolBar();
        bar.setFloatable(false);
        JLabel t = new JLabel(title);
        t.putClientProperty("FlatLaf.styleClass", "h4");
        bar.add(t);
        bar.add(Box.createHorizontalStrut(12));
        ButtonGroup g = new ButtonGroup();
        for (int i = 0; i < modes.length; i++) {
            int m = i;
            g.add(modes[i]);
            bar.add(modes[i]);
            modes[i].addActionListener(e -> { sync(); mode = m; render(); });
        }
        modes[0].setSelected(true);
        bar.add(Box.createHorizontalGlue());
        info.setEnabled(false);
        bar.add(info);
        bar.add(Box.createHorizontalStrut(8));
        find.putClientProperty("JTextField.placeholderText", "Find, Enter for next");
        find.setMaximumSize(new Dimension(200, 30));
        find.addActionListener(e -> next());
        find.getDocument().addDocumentListener(Ui.onEdit(this::highlight));
        bar.add(find);
        add(bar, BorderLayout.NORTH);
        JTable table = new JTable(paramModel);
        table.setRowHeight(26);
        table.putClientProperty("terminateEditOnFocusLost", true);
        int[] w = {70, 170, 380};
        for (int i = 0; i < w.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
        center.add(new JScrollPane(area), "text");
        center.add(new JScrollPane(table), "params");
        params_ = table;
        add(center, BorderLayout.CENTER);
        int menu = Ui.MENU;
        Ui.key(this, KeyStroke.getKeyStroke(KeyEvent.VK_F, menu), WHEN_ANCESTOR_OF_FOCUSED_COMPONENT, find::requestFocusInWindow);
        Ui.key(area, KeyStroke.getKeyStroke(KeyEvent.VK_Z, menu), WHEN_FOCUSED, () -> { if (undo.canUndo()) undo.undo(); });
        Ui.key(area, KeyStroke.getKeyStroke(KeyEvent.VK_Y, menu), WHEN_FOCUSED, () -> { if (undo.canRedo()) undo.redo(); });
        area.getDocument().addUndoableEditListener(undo);
        render();
    }
    JTextArea area() { return area; }

    /** Adds the context menu. request supplies the request this message belongs to, or null when there is none. */
    void menu(Ui ui, Supplier<Upstream.Target> target, Supplier<byte[]> request, Supplier<Net> net) {
        Runnable replay = () -> {
            byte[] r = request.get();
            if (r == null || r.length == 0 || target.get() == null) return;
            ui.replay.open(target.get(), r, net.get());
            ui.show("Replay");
        };
        Ui.key(area, KeyStroke.getKeyStroke(KeyEvent.VK_R, Ui.MENU), WHEN_FOCUSED, replay);
        Ui.textMenu(ui, area, m -> {
            byte[] r = request.get();
            Upstream.Target t = target.get();
            boolean ok = r != null && r.length > 0 && t != null;
            String what = response ? "Send request to " : "Send to ";
            Ui.item(m, what + "Replay", KeyEvent.VK_R, replay).setEnabled(ok);
            Ui.item(m, what + "Fuzz", 0, () -> { ui.fuzz.load(t, r); ui.show("Fuzz"); }).setEnabled(ok);
        }, m -> {
            byte[] r = request.get();
            Upstream.Target t = target.get();
            boolean ok = r != null && r.length > 0 && t != null;
            if (area.isEditable()) {
                JMenu conv = new JMenu("Convert selection");
                for (String op : java.util.List.of("URL encode", "URL encode all", "URL decode", "Base64 encode", "Base64 decode", "Hex encode", "Hex decode", "HTML encode", "HTML decode", "Unicode encode", "Unicode decode"))
                    Ui.item(conv, op, 0, () -> {
                        try { area.replaceSelection(ToolsPanel.convert(op, area.getSelectedText())); }
                        catch (RuntimeException e) { Log.add(op + " failed: " + e.getMessage()); }
                    });
                conv.setEnabled(area.getSelectedText() != null);
                m.add(conv);
                if (!response) Ui.item(m, "Switch GET / POST", 0, () -> set(Craft.switchMethod(get()), false)).setEnabled(ok);
                m.addSeparator();
            }
            Exchange x = new Exchange();
            if (ok) { x.host = t.host(); x.port = t.port(); x.tls = t.tls(); x.describe(r, null); }
            Ui.item(m, "Copy URL", 0, () -> Ui.copy(x.url())).setEnabled(ok);
            Ui.item(m, "Copy as curl (bash)", 0, () -> Ui.copy(TrafficPanel.curl(x, r))).setEnabled(ok);
            if (!response) Ui.item(m, "Copy CSRF test page", 0, () -> { Ui.copy(Craft.csrf(t, r)); Log.add("CSRF test page copied. Save it as .html and open it in a logged-in browser"); }).setEnabled(ok);
            if (t != null && t.tls()) Ui.item(m, "Scan TLS of " + t.host(), 0, () -> { ui.show("Findings"); ui.findings.scanTls(t); });
            byte[] d = get();
            Ui.item(m, "Export message...", 0, () -> ui.export(response ? "response.txt" : "request.txt", d)).setEnabled(d.length > 0);
            Ui.item(m, "Export body...", 0, () -> ui.export("body.bin", Http.decompress(Http.Head.parse(d), Http.body(d)))).setEnabled(d.length > Http.headEnd(d));
        });
    }

    void set(byte[] d, boolean isResponse) {
        data = d;
        response = isResponse;
        codec = new TextCodec(editable ? d : new byte[0]);
        if (editable && mode != 0) { mode = 0; modes[0].setSelected(true); }
        render();
    }
    byte[] get() { sync(); return data; }

    private void sync() {
        if (params_.isEditing()) params_.getCellEditor().stopCellEditing();
        if (!editable || mode != 0) return;
        String s = area.getText();
        if (s.equals(codec.text)) return;
        data = codec.encode(s);
        codec = new TextCodec(data);
    }

    private void render() {
        cards.show(center, mode == 3 ? "params" : "text");
        if (mode == 3) {
            params = Params.parse(data, response);
            paramModel.fireTableStructureChanged();
            int[] w = {70, 170, 380};
            for (int i = 0; i < w.length; i++) params_.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
        }
        boolean edit = editable && mode == 0;
        String s;
        if (edit) s = codec.text;
        else {
            s = mode == 2 ? hex(data) : display(data, response, mode == 1);
            if (s.length() > CAP) s = s.substring(0, CAP) + "\n\n[Showing the first 512 KB. Export the full body from the Traffic table's context menu.]";
        }
        area.setEditable(edit);
        area.setLineWrap(s.length() < CAP / 2);
        area.setText(s);
        area.setCaretPosition(0);
        undo.discardAllEdits();
        info.setText(data.length == 0 ? "" : Ui.size(data.length - Http.headEnd(data)) + " body");
        highlight();
    }

    static String display(byte[] d, boolean response, boolean pretty) {
        if (d.length == 0) return "";
        Http.Head h = Http.Head.parse(d);
        byte[] body = Http.decompress(h, Http.body(d));
        String head = new String(d, 0, Http.headEnd(d), StandardCharsets.UTF_8).replace("\r", "");
        String text = decode(h, body);
        if (pretty) {
            String t = text.stripLeading();
            if (t.startsWith("{") || t.startsWith("[")) text = json(text);
            else if (h.has("Content-Type", "x-www-form-urlencoded")) text = text.replace("&", "\n&");
            else if (h.has("Content-Type", "html") || h.has("Content-Type", "xml")) text = markup(text);
        }
        return head + text.replace("\r\n", "\n").replace('\r', TextCodec.CR);
    }
    private static String decode(Http.Head h, byte[] body) {
        String ct = h.get("Content-Type");
        if (ct != null) {
            int i = ct.toLowerCase(Locale.ROOT).indexOf("charset=");
            if (i >= 0) try { return new String(body, Charset.forName(ct.substring(i + 8).split("[; ]")[0].replace("\"", "").trim())); }
            catch (IllegalArgumentException e) { /* unknown charset, guess below */ }
        }
        String u = TextCodec.strictUtf8(body);
        return u != null ? u : new String(body, StandardCharsets.ISO_8859_1);
    }
    /** Re-indents JSON-like text without validating it, so malformed payloads stay visible. */
    static String json(String s) {
        StringBuilder b = new StringBuilder(s.length() * 2);
        int depth = 0;
        boolean str = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (str) {
                b.append(c);
                if (c == '\\' && i + 1 < s.length()) b.append(s.charAt(++i));
                else if (c == '"') str = false;
                continue;
            }
            switch (c) {
                case '"' -> { str = true; b.append(c); }
                case '{', '[' -> {
                    int j = i + 1;
                    while (j < s.length() && Character.isWhitespace(s.charAt(j))) j++;
                    if (j < s.length() && s.charAt(j) == (c == '{' ? '}' : ']')) { b.append(c).append(s.charAt(j)); i = j; }
                    else line(b.append(c), ++depth);
                }
                case '}', ']' -> { depth = Math.max(0, depth - 1); line(b, depth); b.append(c); }
                case ',' -> line(b.append(c), depth);
                case ':' -> b.append(": ");
                default -> { if (!Character.isWhitespace(c)) b.append(c); }
            }
        }
        return b.toString();
    }
    private static void line(StringBuilder b, int depth) { b.append('\n').append("  ".repeat(Math.min(depth, 100))); }
    private static String markup(String s) { return s.replaceAll(">\\s*<(?!/)", ">\n<"); }

    static String hex(byte[] d) {
        StringBuilder b = new StringBuilder();
        int n = Math.min(d.length, 128 * 1024);
        for (int i = 0; i < n; i += 16) {
            b.append(String.format("%08x  ", i));
            StringBuilder t = new StringBuilder();
            for (int j = i; j < i + 16; j++) {
                if (j < n) {
                    b.append(Character.forDigit(d[j] >> 4 & 15, 16)).append(Character.forDigit(d[j] & 15, 16)).append(' ');
                    t.append(d[j] >= 32 && d[j] < 127 ? (char) d[j] : '.');
                } else b.append("   ");
                if (j == i + 7) b.append(' ');
            }
            b.append(' ').append(t).append('\n');
        }
        if (n < d.length) b.append("[Showing the first 128 KB]");
        return b.toString();
    }

    private void highlight() {
        Highlighter hl = area.getHighlighter();
        hl.removeAllHighlights();
        String q = find.getText().toLowerCase(Locale.ROOT);
        if (q.isEmpty()) return;
        String s = area.getText().toLowerCase(Locale.ROOT);
        var paint = new DefaultHighlighter.DefaultHighlightPainter(new Color(0xE0A030));
        int n = 0;
        for (int i = s.indexOf(q); i >= 0 && n < 2000; i = s.indexOf(q, i + q.length()), n++)
            try { hl.addHighlight(i, i + q.length(), paint); } catch (BadLocationException e) { break; }
    }
    private void next() {
        String q = find.getText().toLowerCase(Locale.ROOT), s = area.getText().toLowerCase(Locale.ROOT);
        if (q.isEmpty()) return;
        int i = s.indexOf(q, area.getSelectionEnd());
        if (i < 0) i = s.indexOf(q);
        if (i < 0) { Toolkit.getDefaultToolkit().beep(); return; }
        area.select(i, i + q.length());
        area.getCaret().setSelectionVisible(true);
    }
}
