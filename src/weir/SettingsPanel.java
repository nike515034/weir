package weir;

import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.List;
import java.util.regex.*;
import javax.swing.*;
import javax.swing.table.DefaultTableModel;

final class SettingsPanel extends JPanel {
    private final JPanel form = new JPanel();
    SettingsPanel(Ui ui) {
        super(new BorderLayout());
        Settings cfg = ui.cfg;
        form.setLayout(new BoxLayout(form, BoxLayout.Y_AXIS));
        form.setBorder(BorderFactory.createEmptyBorder(10, 18, 18, 18));

        JComboBox<String> bind = new JComboBox<>(new String[]{"127.0.0.1", "0.0.0.0"});
        bind.setEditable(true);
        bind.setSelectedItem(cfg.bind);
        JSpinner port = port(cfg.port);
        section("Listener", "Use 0.0.0.0 to accept phones and other devices. Anyone on the network can then use this proxy, so change it back afterwards.");
        add(Ui.row(new JLabel("Address"), bind, new JLabel("Port"), port, Ui.button("Apply and restart", () -> {
            cfg.bind = String.valueOf(bind.getSelectedItem()).trim();
            cfg.port = (Integer) port.getValue();
            cfg.save();
            ui.restart();
        })));

        section("CA certificate", "Install on the test device to inspect HTTPS, or get it from http://weir.local through the proxy. Private key: " + Settings.DIR + ".");
        add(Ui.row(Ui.button("Export .cer...", () -> { try { ui.export("weir-ca.cer", ui.ca.caCert.getEncoded()); } catch (Exception e) { ui.error(e.getMessage()); } }),
                Ui.button("Export .pem...", () -> { try { ui.export("weir-ca.pem", ui.ca.pem().getBytes()); } catch (Exception e) { ui.error(e.getMessage()); } }),
                Ui.button("Export Android system certificate...", () -> { try { ui.export(ui.ca.androidName(), ui.ca.pem().getBytes()); } catch (Exception e) { ui.error(e.getMessage()); } })));

        JTextArea scope = new JTextArea(5, 30), pass = new JTextArea(5, 30);
        pass.setText(String.join("\n", cfg.passthrough));
        addComponentListener(new java.awt.event.ComponentAdapter() {
            @Override public void componentShown(java.awt.event.ComponentEvent e) { scope.setText(String.join("\n", cfg.scope)); }
        });
        section("Hosts", "One per line, * is a wildcard, e.g. *.example.com. An empty scope means every host. Use passthrough for hosts with certificate pinning.");
        add(Ui.row(titled("Scope", scope), titled("Passthrough (not decrypted)", pass), Ui.button("Apply", () -> {
            cfg.scope = Settings.lines(scope.getText());
            cfg.passthrough = Settings.lines(pass.getText());
            cfg.save();
            Log.add("Host lists applied");
        })));

        JComboBox<String> type = new JComboBox<>(new String[]{"None", "HTTP", "SOCKS5"});
        type.setSelectedIndex(cfg.upstreamType.equals("http") ? 1 : cfg.upstreamType.equals("socks") ? 2 : 0);
        JTextField host = new JTextField(cfg.upstreamHost, 18);
        JSpinner upPort = port(cfg.upstreamPort);
        section("Upstream proxy", "Send traffic on through another proxy.");
        add(Ui.row(type, host, new JLabel("Port"), upPort, Ui.button("Apply", () -> {
            if (type.getSelectedIndex() > 0 && host.getText().isBlank()) { ui.error("Enter the upstream proxy host"); return; }
            cfg.upstreamHost = host.getText().trim();
            cfg.upstreamPort = (Integer) upPort.getValue();
            cfg.upstreamType = List.of("none", "http", "socks").get(type.getSelectedIndex());
            cfg.save();
            Log.add("Upstream proxy applied");
        })));

        section("Outgoing protocols", "Used for every connection to a target. Each Replay tab can override it. Browsers and apps always reach Weir over HTTP/1.x.");
        JComboBox<String> http = new JComboBox<>(Net.HTTP_LABELS.toArray(new String[0]));
        http.setSelectedIndex(Net.HTTP.indexOf(cfg.net.http()));
        JCheckBox[] vs = new JCheckBox[Net.TLS.size()];
        JPanel netRow = Ui.row(new JLabel("HTTP"), http, new JLabel("  TLS"));
        for (int i = 0; i < vs.length; i++) netRow.add(vs[i] = new JCheckBox("1." + i, cfg.net.tls().contains(Net.TLS.get(i))));
        List<List<String>> suites = new ArrayList<>(List.of(cfg.net.ciphers()));
        JButton pick = new JButton(cipherLabel(cfg.net.ciphers()));
        pick.addActionListener(e -> {
            List<String> c = CipherDialog.choose(this, suites.get(0));
            if (c != null) { suites.set(0, c); pick.setText(cipherLabel(c)); }
        });
        netRow.add(pick);
        netRow.add(Ui.button("Apply", () -> {
            List<String> on = new ArrayList<>();
            for (int i = 0; i < vs.length; i++) if (vs[i].isSelected()) on.add(Net.TLS.get(i));
            if (on.isEmpty()) { ui.error("Tick at least one TLS version"); return; }
            cfg.net = new Net(Net.HTTP.get(http.getSelectedIndex()), List.copyOf(on), suites.get(0));
            cfg.save();
            Log.add("Outgoing protocols applied");
        }));
        add(netRow);

        section("Browser", "Open browser starts Chrome in its own profile. Your everyday Chrome and the system certificates are not touched.");
        JTextField exe = new JTextField(cfg.browser, 34);
        java.nio.file.Path found = Browser.find();
        exe.putClientProperty("JTextField.placeholderText", found == null ? "Chrome was not found, enter its path" : found.toString());
        exe.getDocument().addDocumentListener(Ui.onEdit(() -> { cfg.browser = exe.getText().trim(); cfg.save(); }));
        JCheckBox keep = new JCheckBox("Keep logins after closing", cfg.browserKeep);
        keep.addActionListener(e -> { cfg.browserKeep = keep.isSelected(); cfg.save(); });
        add(Ui.row(new JLabel("Chrome"), exe, Ui.button("Browse...", () -> {
            JFileChooser c = new JFileChooser();
            if (c.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) exe.setText(c.getSelectedFile().getPath());
        }), keep, Ui.button("Clear kept logins", () -> {
            try { ui.browser.clearKept(); Log.add("Kept logins deleted"); } catch (java.io.IOException e) { ui.error(e.getMessage()); }
        })));

        section("Host overrides and client certificate", "Overrides work like a hosts file: name, space, IP address. The certificate and its password are forgotten when Weir closes.");
        JTextArea over = new JTextArea(4, 30);
        over.setText(String.join("\n", cfg.hosts));
        JTextField file = new JTextField(20);
        JPasswordField pw = new JPasswordField(10);
        JPanel cert = new JPanel(new GridLayout(2, 1));
        cert.add(Ui.row(new JLabel("PKCS#12 file"), file, Ui.button("Browse...", () -> {
            JFileChooser c = new JFileChooser();
            if (c.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) file.setText(c.getSelectedFile().getPath());
        })));
        cert.add(Ui.row(new JLabel("Password"), pw, Ui.button("Use certificate", () -> {
            try { ui.up.clientCertificate(java.nio.file.Path.of(file.getText().trim()), pw.getPassword()); Log.add("Client certificate in use"); }
            catch (Exception e) { ui.error(e.getMessage()); }
        }), Ui.button("Stop using", () -> {
            try { ui.up.clientCertificate(null, null); Log.add("Client certificate removed"); } catch (Exception e) { ui.error(e.getMessage()); }
        })));
        add(Ui.row(titled("Overrides", over), Ui.button("Apply", () -> { cfg.hosts = Settings.lines(over.getText()); cfg.save(); Log.add("Host overrides applied"); }), cert));

        section("Match and replace", "Edit messages passing through the proxy with regex. Replacements can use $1. Replace a whole header line with nothing to remove it.");
        DefaultTableModel m = new DefaultTableModel(new Object[]{"On", "Applies to", "Find (regex)", "Replace with"}, 0) {
            @Override public Class<?> getColumnClass(int c) { return c == 0 ? Boolean.class : String.class; }
        };
        for (Settings.Rule r : cfg.rules) m.addRow(new Object[]{r.on(), r.target(), r.pattern(), r.replacement()});
        JTable t = new JTable(m);
        t.setRowHeight(26);
        t.putClientProperty("terminateEditOnFocusLost", true);
        t.getColumnModel().getColumn(1).setCellEditor(new DefaultCellEditor(new JComboBox<>(new String[]{Settings.REQ_HEAD, Settings.REQ_BODY, Settings.RESP_HEAD, Settings.RESP_BODY})));
        t.getColumnModel().getColumn(0).setMaxWidth(60);
        t.getColumnModel().getColumn(1).setMinWidth(140);
        JScrollPane sp = new JScrollPane(t);
        sp.setPreferredSize(new Dimension(760, 170));
        add(Ui.row(sp));
        add(Ui.row(Ui.button("Add", () -> m.addRow(new Object[]{true, Settings.REQ_HEAD, "", ""})),
                Ui.button("Remove selected", () -> { if (t.isEditing()) t.getCellEditor().cancelCellEditing(); int r = t.getSelectedRow(); if (r >= 0) m.removeRow(r); }),
                Ui.button("Apply", () -> {
                    if (t.isEditing()) t.getCellEditor().stopCellEditing();
                    List<Settings.Rule> rs = new ArrayList<>();
                    for (int i = 0; i < m.getRowCount(); i++) {
                        String p = String.valueOf(m.getValueAt(i, 2));
                        if (p.isEmpty()) continue;
                        try { Pattern.compile(p); } catch (PatternSyntaxException e) { ui.error("Row " + (i + 1) + " has a regex error: " + e.getDescription()); return; }
                        rs.add(new Settings.Rule((Boolean) m.getValueAt(i, 0), String.valueOf(m.getValueAt(i, 1)), p, String.valueOf(m.getValueAt(i, 3))));
                    }
                    cfg.rules = List.copyOf(rs);
                    cfg.save();
                    Log.add("Replace rules applied: " + rs.size() + "");
                })));
        JPanel wrap = new JPanel(new BorderLayout());
        wrap.add(form, BorderLayout.NORTH);
        JScrollPane s = new JScrollPane(wrap);
        s.setBorder(BorderFactory.createEmptyBorder());
        s.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        s.getVerticalScrollBar().setUnitIncrement(20);
        super.add(s, BorderLayout.CENTER);
    }
    private static String cipherLabel(List<String> c) { return c.isEmpty() ? "Ciphers: default..." : "Ciphers: " + c.size() + " selected..."; }
    private static JSpinner port(int v) {
        JSpinner s = new JSpinner(new SpinnerNumberModel(Math.min(65535, Math.max(1, v)), 1, 65535, 1));
        s.setEditor(new JSpinner.NumberEditor(s, "#"));
        return s;
    }
    private void add(JPanel p) { p.setAlignmentX(0); form.add(p); }
    private void section(String title, String help) {
        JLabel t = new JLabel(title), h = new JLabel(help);
        t.putClientProperty("FlatLaf.styleClass", "h3");
        t.setBorder(BorderFactory.createEmptyBorder(16, 8, 2, 16));
        h.setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 0));
        h.putClientProperty("FlatLaf.style", "foreground: $Label.disabledForeground");
        form.add(t);
        form.add(h);
    }
    private static JPanel titled(String s, JTextArea a) {
        JPanel p = new JPanel(new BorderLayout(0, 4));
        p.add(new JLabel(s), BorderLayout.NORTH);
        p.add(new JScrollPane(a));
        return p;
    }
}
