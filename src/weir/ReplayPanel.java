package weir;

import java.awt.*;
import java.awt.event.KeyEvent;
import java.util.*;
import java.util.List;
import javax.swing.*;

/** Tabs for editing and resending single requests, each with its own send history. */
final class ReplayPanel extends JPanel {
    private static final byte[] SAMPLE = "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Weir\r\nConnection: close\r\n\r\n".getBytes();
    private final Ui ui;
    private final JTabbedPane tabs = new JTabbedPane();
    private int n = 1;

    ReplayPanel(Ui ui) {
        super(new BorderLayout());
        this.ui = ui;
        tabs.setTabLayoutPolicy(JTabbedPane.SCROLL_TAB_LAYOUT);
        tabs.putClientProperty("JTabbedPane.tabClosable", true);
        tabs.putClientProperty("JTabbedPane.tabCloseCallback", (java.util.function.BiConsumer<JTabbedPane, Integer>) (t, i) -> {
            ((Tab) t.getComponentAt(i)).cancel();
            t.removeTabAt(i);
            save();
        });
        tabs.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mousePressed(java.awt.event.MouseEvent e) { if (e.isPopupTrigger()) popup(e); }
            @Override public void mouseReleased(java.awt.event.MouseEvent e) { if (e.isPopupTrigger()) popup(e); }
            @Override public void mouseClicked(java.awt.event.MouseEvent e) { int i = tabs.indexAtLocation(e.getX(), e.getY()); if (e.getClickCount() == 2 && i >= 0) rename(i); }
        });
        JButton add = Ui.button("+ New", () -> open(new Upstream.Target("example.com", 443, true, null), SAMPLE));
        tabs.putClientProperty("JTabbedPane.trailingComponent", Ui.row(add, Ui.button("From curl...", this::curl)));
        add(tabs);
        open(new Upstream.Target("example.com", 443, true, null), SAMPLE);
    }
    void open(Upstream.Target t, byte[] req) { open(t, req, Net.GLOBAL); }
    void open(Upstream.Target t, byte[] req, Net net) {
        Tab tab = new Tab(t, req);
        tab.setNet(net);
        tabs.addTab(n++ + "  " + t.host(), tab);
        tabs.setSelectedIndex(tabs.getTabCount() - 1);
        save();
    }
    private void popup(java.awt.event.MouseEvent e) {
        int i = tabs.indexAtLocation(e.getX(), e.getY());
        if (i < 0) return;
        Tab t = (Tab) tabs.getComponentAt(i);
        JPopupMenu m = new JPopupMenu();
        Ui.item(m, "Rename...", 0, () -> rename(i));
        Ui.item(m, "Duplicate", 0, () -> { open(t.target.get(), t.req.get(), t.net()); tabs.setTitleAt(tabs.getTabCount() - 1, tabs.getTitleAt(i) + " copy"); save(); });
        Ui.item(m, "Close others", 0, () -> { for (int k = tabs.getTabCount() - 1; k >= 0; k--) if (tabs.getComponentAt(k) != t) { ((Tab) tabs.getComponentAt(k)).cancel(); tabs.removeTabAt(k); } save(); });
        m.show(tabs, e.getX(), e.getY());
    }
    private void rename(int i) {
        String s = JOptionPane.showInputDialog(ui.frame, "Tab name", tabs.getTitleAt(i));
        if (s != null && !s.isBlank()) { tabs.setTitleAt(i, s.trim()); save(); }
    }
    private void curl() {
        JTextArea a = new JTextArea(12, 70);
        a.setLineWrap(true);
        try {
            String c = (String) Toolkit.getDefaultToolkit().getSystemClipboard().getData(java.awt.datatransfer.DataFlavor.stringFlavor);
            if (c != null && c.stripLeading().startsWith("curl")) a.setText(c);
        } catch (Exception e) { /* clipboard holds no text */ }
        while (JOptionPane.showConfirmDialog(ui.frame, new JScrollPane(a), "Paste a curl command", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION)
            try { Craft.Made m = Craft.fromCurl(a.getText()); open(m.target(), m.request()); return; }
            catch (java.io.IOException | RuntimeException e) { ui.error("Could not read this command: " + e.getMessage()); }
    }

    // ---- tabs are kept in the project file ----
    private boolean restoring;
    void save() {
        if (restoring || ui.store == null) return;
        try {
            java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
            java.io.DataOutputStream d = new java.io.DataOutputStream(b);
            d.writeInt(tabs.getTabCount());
            for (int i = 0; i < tabs.getTabCount(); i++) {
                Tab t = (Tab) tabs.getComponentAt(i);
                Upstream.Target g = t.target.get();
                Net k = t.net();
                d.writeUTF(tabs.getTitleAt(i));
                d.writeUTF(g.host());
                d.writeInt(g.port());
                d.writeBoolean(g.tls());
                d.writeUTF(g.sni() == null ? "" : g.sni());
                d.writeUTF(k.http() == null ? "-" : k.http());
                d.writeUTF(k.tls() == null ? "-" : String.join(",", k.tls()));
                d.writeUTF(k.ciphers() == null ? "-" : String.join(",", k.ciphers()));
                byte[] r = t.req.get();
                d.writeInt(r.length);
                d.write(r);
            }
            ui.store.state("replay", b.toByteArray());
        } catch (java.io.IOException e) { Log.add("Could not keep the Replay tabs: " + e.getMessage()); }
    }
    /** Shows the tabs of the current project. */
    void reload() {
        byte[] s = ui.store.state("replay");
        if (s == null) { save(); return; }
        restoring = true;
        try (java.io.DataInputStream d = new java.io.DataInputStream(new java.io.ByteArrayInputStream(s))) {
            tabs.removeAll();
            for (int k = d.readInt(); k > 0; k--) {
                String title = d.readUTF(), host = d.readUTF();
                int port = d.readInt();
                boolean tls = d.readBoolean();
                String sni = d.readUTF(), h = d.readUTF(), v = d.readUTF(), c = d.readUTF();
                byte[] r = d.readNBytes(d.readInt());
                open(new Upstream.Target(host, port, tls, sni.isEmpty() ? null : sni), r, new Net(h.equals("-") ? null : h, v.equals("-") ? null : List.of(v.split(",")),
                        c.equals("-") ? null : c.isEmpty() ? List.of() : List.of(c.split(","))));
                tabs.setTitleAt(tabs.getTabCount() - 1, title);
            }
            n = tabs.getTabCount() + 1;
        } catch (java.io.IOException | RuntimeException e) { Log.add("Could not restore the Replay tabs: " + e.getMessage()); }
        finally { restoring = false; }
    }

    private record Sent(Upstream.Target target, Net net, byte[] req, byte[] resp, String info) { }

    private final class Tab extends JPanel {
        final Ui.TargetBar target = new Ui.TargetBar();
        final MessageView req = new MessageView("Request", true), resp = new MessageView("Response", false);
        final JCheckBox fix = new JCheckBox("Update Content-Length", true);
        final JButton send = Ui.button("Send", this::send), prev = Ui.button("‹", () -> go(-1)), next = Ui.button("›", () -> go(1));
        final JComboBox<String> http = new JComboBox<>(), tls = new JComboBox<>(new String[]{"Global", "All versions", "TLS 1.0 only", "TLS 1.1 only", "TLS 1.2 only", "TLS 1.3 only"});
        final JButton ciphers = Ui.button("", this::cipherMenu);
        final JButton follow = Ui.button("Follow redirect", this::follow), race = Ui.button("Race...", this::race);
        List<String> suites; // null follows the global setting
        final JLabel info = new JLabel(" ");
        final List<Sent> history = new ArrayList<>();
        int at = -1;
        volatile Upstream.Conn conn;
        volatile boolean busy, cancelled;

        Tab(Upstream.Target t, byte[] r) {
            super(new BorderLayout());
            target.set(t);
            req.set(r, false);
            Ui.primary(send);
            send.setToolTipText("Ctrl/Cmd + Enter");
            fix.setToolTipText("Turn off to send the bytes as written, for testing mismatched lengths");
            Ui.key(this, KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, Ui.MENU), WHEN_ANCESTOR_OF_FOCUSED_COMPONENT, this::send);
            JPanel top = Ui.row(send, prev, next, fix);
            top.add(target);
            http.addItem("Global");
            Net.HTTP_LABELS.forEach(http::addItem);
            http.setToolTipText("As written follows the version in the request line; HTTP/2 there sends HTTP/2");
            setNet(Net.GLOBAL);
            JPanel bars = new JPanel(new GridLayout(2, 1));
            bars.add(top);
            bars.add(Ui.row(new JLabel("HTTP"), http, new JLabel("TLS"), tls, new JLabel("Ciphers"), ciphers, follow, race));
            race.setToolTipText("Send many copies at the same moment to test for race conditions");
            add(bars, BorderLayout.NORTH);
            add(Ui.split(JSplitPane.HORIZONTAL_SPLIT, req, resp, 0.5));
            info.setBorder(BorderFactory.createEmptyBorder(3, 10, 3, 10));
            add(info, BorderLayout.SOUTH);
            req.menu(ui(), target::get, req::get, this::net);
            resp.menu(ui(), target::get, () -> at < 0 ? req.get() : history.get(at).req, this::net);
            nav();
        }
        Net net() {
            int h = http.getSelectedIndex(), t = tls.getSelectedIndex();
            return new Net(h == 0 ? null : Net.HTTP.get(h - 1), t == 0 ? null : t == 1 ? Net.TLS : List.of(Net.TLS.get(t - 2)), suites);
        }
        void setNet(Net n) {
            http.setSelectedIndex(n.http() == null ? 0 : 1 + Net.HTTP.indexOf(n.http()));
            tls.setSelectedIndex(n.tls() == null ? 0 : n.tls().size() > 1 ? 1 : 2 + Net.TLS.indexOf(n.tls().get(0)));
            suites = n.ciphers();
            ciphers.setText(suites == null ? "Global" : suites.isEmpty() ? "Default" : suites.size() + " selected");
            ciphers.setToolTipText(suites == null || suites.isEmpty() ? null : String.join(", ", suites.subList(0, Math.min(5, suites.size()))));
        }
        void cipherMenu() {
            JPopupMenu m = new JPopupMenu();
            Ui.item(m, "Global", 0, () -> { suites = null; setNet(net()); });
            Ui.item(m, "Choose...", 0, () -> {
                List<String> c = CipherDialog.choose(this, suites != null ? suites : ui().cfg.net.ciphers());
                if (c != null) { suites = c; setNet(net()); }
            });
            m.show(ciphers, 0, ciphers.getHeight());
        }
        Ui ui() { return ReplayPanel.this.ui; }
        void cancel() { cancelled = true; Upstream.Conn c = conn; if (c != null) c.close(); }
        Craft.Made nextHop() {
            if (at < 0 || busy) return null;
            Sent s = history.get(at);
            try { return Craft.redirect(s.target, s.req, s.resp); } catch (java.io.IOException e) { return null; }
        }
        void follow() {
            Craft.Made m = nextHop();
            if (m == null) return;
            target.set(m.target());
            req.set(m.request(), false);
            send();
        }
        void race() {
            Upstream.Target t = target.get();
            if (t.host().isEmpty() || busy) return;
            JSpinner k = new JSpinner(new SpinnerNumberModel(10, 2, 50, 1));
            if (JOptionPane.showConfirmDialog(ui().frame, Ui.row(new JLabel("Copies to send at the same moment"), k), "Race", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) return;
            byte[] r = fix.isSelected() ? Http.fixContentLength(req.get()) : req.get();
            Net net = net();
            int copies = (Integer) k.getValue();
            race.setEnabled(false);
            info.setText("Racing...");
            new SwingWorker<List<Race.Shot>, Void>() {
                @Override protected List<Race.Shot> doInBackground() throws Exception { return Race.run(ui(), t, r, net, copies); }
                @Override protected void done() {
                    race.setEnabled(true);
                    try { List<Race.Shot> l = get(); info.setText("Race finished"); results(l); } catch (Exception e) { info.setText("Race failed: " + e.getMessage()); }
                }
            }.execute();
        }
        void results(List<Race.Shot> l) {
            javax.swing.table.DefaultTableModel m = new javax.swing.table.DefaultTableModel(new Object[]{"#", "Status", "Length", "ms", "Error"}, 0) { @Override public boolean isCellEditable(int a, int b) { return false; } };
            for (Race.Shot s : l) m.addRow(new Object[]{s.n(), s.x().status, s.x().respLen, s.x().millis, s.x().error});
            JTable t = new JTable(m);
            t.setRowHeight(26);
            MessageView v = new MessageView("Response", false);
            Store st = ui().store;
            t.getSelectionModel().addListSelectionListener(e -> { if (!e.getValueIsAdjusting() && t.getSelectedRow() >= 0) v.set(st.response(l.get(t.getSelectedRow()).x()), true); });
            JDialog d = new JDialog(ui().frame, "Race results", false);
            d.add(Ui.split(JSplitPane.VERTICAL_SPLIT, new JScrollPane(t), v, 0.5));
            d.setSize(760, 600);
            d.setLocationRelativeTo(ui().frame);
            if (!l.isEmpty()) t.setRowSelectionInterval(0, 0);
            d.setVisible(true);
        }
        void nav() { follow.setEnabled(nextHop() != null); prev.setEnabled(at > 0 && !busy); next.setEnabled(at < history.size() - 1 && !busy); }
        void go(int d) {
            if (at + d < 0 || at + d >= history.size()) return;
            at += d;
            Sent s = history.get(at);
            target.set(s.target);
            setNet(s.net);
            req.set(s.req, false);
            resp.set(s.resp, true);
            info.setText((at + 1) + "/" + history.size() + "   " + s.info);
            nav();
        }
        void send() {
            if (busy) { cancel(); return; }
            Upstream.Target t = target.get();
            if (t.host().isEmpty()) { info.setText("Enter a host"); return; }
            byte[] r = fix.isSelected() ? Http.fixContentLength(req.get()) : req.get();
            if (!Arrays.equals(r, req.get())) req.set(r, false);
            Net net = net();
            busy = true;
            cancelled = false;
            send.setText("Cancel");
            info.setText("Sending...");
            nav();
            new Thread(() -> {
                Exchange x = new Exchange();
                x.source = "replay";
                byte[] out = new byte[0];
                String msg;
                try {
                    Upstream.Result res = Fuzzer.record(ui(), x, t, r, net, c -> { conn = c; if (cancelled) c.close(); });
                    out = res.response;
                    msg = x.status + "   " + Ui.size(res.length) + "   " + res.millis + " ms   " + res.protocol + (res.truncated ? "   (incomplete response)" : "");
                } catch (Exception e) { msg = cancelled ? "Cancelled" : "Failed: " + e.getMessage(); }
                byte[] o = out;
                String m = msg;
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    conn = null;
                    send.setText("Send");
                    history.add(new Sent(t, net, r, o, m));
                    if (history.size() > 100) history.remove(0);
                    at = history.size() - 1;
                    resp.set(o, true);
                    info.setText((at + 1) + "/" + history.size() + "   " + m);
                    nav();
                    save();
                });
            }, "replay").start();
        }
    }
}
