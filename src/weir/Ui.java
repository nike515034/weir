package weir;

import com.formdev.flatlaf.*;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.awt.event.*;
import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.function.Consumer;
import javax.swing.*;
import javax.swing.event.*;
import javax.swing.filechooser.FileNameExtensionFilter;

/** Main window: page buttons in one row at the top, one page at a time below. */
final class Ui {
    static final int MENU = GraphicsEnvironment.isHeadless() ? InputEvent.CTRL_DOWN_MASK : Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
    final Settings cfg;
    final CertAuthority ca;
    final Upstream up;
    final Intercept hold;
    final ProxyServer proxy;
    final Browser browser;
    Store store;
    final JFrame frame = new JFrame();
    private final CardLayout cards = new CardLayout();
    private final JPanel body = new JPanel(cards);
    private final JPanel top = new JPanel(new BorderLayout()), tabs = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
    private final Map<String, JToggleButton> nav = new LinkedHashMap<>();
    private final JLabel status = new JLabel(), last = new JLabel();
    final TrafficPanel traffic;
    final InterceptPanel intercept;
    final ReplayPanel replay;
    final FuzzPanel fuzz;
    final AccessPanel access;
    final FindingsPanel findings;
    final ToolsPanel.Diff diff;
    final ToolsPanel.Codec codec = new ToolsPanel.Codec();

    static void launch(Settings cfg, CertAuthority ca, Store store, Upstream up, Intercept hold, ProxyServer proxy) {
        System.setProperty("apple.awt.application.name", "Weir");
        SwingUtilities.invokeLater(() -> new Ui(cfg, ca, store, up, hold, proxy).open());
    }

    Ui(Settings cfg, CertAuthority ca, Store store, Upstream up, Intercept hold, ProxyServer proxy) {
        this.cfg = cfg; this.ca = ca; this.store = store; this.up = up; this.hold = hold; this.proxy = proxy;
        browser = new Browser(cfg, ca);
        theme();
        traffic = new TrafficPanel(this);
        intercept = new InterceptPanel(this);
        replay = new ReplayPanel(this);
        fuzz = new FuzzPanel(this);
        access = new AccessPanel(this);
        findings = new FindingsPanel(this);
        diff = new ToolsPanel.Diff();
        JLabel logo = new JLabel("Weir");
        logo.putClientProperty("FlatLaf.style", "font: bold +7; foreground: $Component.accentColor");
        logo.setBorder(BorderFactory.createEmptyBorder(0, 4, 0, 22));
        top.setBorder(BorderFactory.createEmptyBorder(10, 16, 10, 16));
        top.add(logo, BorderLayout.WEST);
        top.add(tabs);
        JButton chrome = button("Open browser", this::browse);
        chrome.setToolTipText("Chrome in a separate profile, already set up for Weir");
        chrome.setFocusable(false);
        top.add(chrome, BorderLayout.EAST);
        body.setBorder(BorderFactory.createEmptyBorder(0, 12, 0, 12));
        page("Traffic", traffic);
        page("Intercept", intercept);
        page("Replay", replay);
        page("Fuzz", fuzz);
        page("Access", access);
        page("Findings", findings);
        page("Codec", codec);
        page("Compare", diff);
        page("Settings", new SettingsPanel(this));
        JPanel foot = new JPanel(new BorderLayout());
        foot.setBorder(BorderFactory.createEmptyBorder(7, 18, 8, 18));
        foot.add(status, BorderLayout.WEST);
        last.setHorizontalAlignment(SwingConstants.RIGHT);
        last.setEnabled(false);
        foot.add(last, BorderLayout.CENTER);
        frame.add(top, BorderLayout.NORTH);
        frame.add(body);
        frame.add(foot, BorderLayout.SOUTH);
        frame.setJMenuBar(menu());
        frame.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        frame.addWindowListener(new WindowAdapter() { @Override public void windowClosing(WindowEvent e) { quit(); } });
        frame.setSize(1320, 840);
        frame.setLocationRelativeTo(null);
        Log.sink = l -> SwingUtilities.invokeLater(() -> { last.setText(l); refreshStatus(); });
        FlatLaf.updateUI(); // field-initialised components predate the theme
        attach();
        show("Traffic");
    }
    void open() {
        frame.setVisible(true);
        restart();
    }
    void browse() {
        if (!proxy.running()) { error("The proxy is not running. Start it in Settings first."); return; }
        try { browser.open("about:blank"); Log.add("Chrome opened through " + Browser.proxyAddress(cfg.bind, cfg.port)); }
        catch (IOException | java.security.GeneralSecurityException | RuntimeException e) { error(e.getMessage()); }
    }
    void restart() {
        try { proxy.start(); }
        catch (IOException | IllegalArgumentException e) {
            Log.add("Could not listen on " + cfg.bind + ":" + cfg.port + ": " + e.getMessage());
            error("Could not listen on " + cfg.bind + ":" + cfg.port + "\n" + e.getMessage() + "\n\nChoose another port in Settings.");
        }
        refreshStatus();
    }
    void refreshStatus() {
        status.setText((proxy.running() ? "● Listening on " + cfg.bind + ":" + cfg.port : "○ Proxy stopped") + "      Project: " + (store.temporary ? "unsaved" : store.file.getFileName()));
        frame.setTitle("Weir - " + (store.temporary ? "Unsaved project" : store.file.getFileName()));
    }
    private void attach() {
        store.onAdd = x -> SwingUtilities.invokeLater(() -> { traffic.added(x); findings.added(x); });
        store.onChange = x -> SwingUtilities.invokeLater(() -> traffic.changed(x));
        proxy.store = store;
        traffic.reload();
        access.clear();
        findings.reload();
        replay.reload();
        refreshStatus();
    }

    private void page(String name, JComponent c) {
        JToggleButton b = new JToggleButton(name);
        b.putClientProperty("FlatLaf.style", "arc: 999; margin: 6,16,6,16; borderWidth: 0; focusWidth: 0; background: $Panel.background;"
                + "hoverBackground: $Weir.hover; selectedBackground: $Component.accentColor; selectedForeground: #fff");
        b.setFocusable(false);
        b.addActionListener(e -> show(name));
        nav.put(name, b);
        tabs.add(b);
        body.add(c, name);
    }
    void show(String name) {
        nav.forEach((k, b) -> b.setSelected(k.equals(name)));
        cards.show(body, name);
    }
    void badge(int held) { nav.get("Intercept").setText(held == 0 ? "Intercept" : "Intercept (" + held + ")"); }

    void theme() {
        Map<String, String> d = new HashMap<>(Map.of("Component.arc", "10", "Button.arc", "10", "TextComponent.arc", "10", "ScrollPane.arc", "12",
                "CheckBox.arc", "6", "ScrollBar.thumbArc", "999", "ScrollBar.width", "11", "SplitPane.dividerSize", "9", "SplitPaneDivider.style", "plain"));
        d.putAll(Map.of("Table.cellMargins", "2,8,2,8", "TableHeader.height", "30", "Component.focusWidth", "0", "Component.innerFocusWidth", "1",
                "Button.margin", "4,14,4,14", "TitlePane.unifiedBackground", "true", "MenuBar.borderColor", "@background"));
        String select, onSelect;
        if (cfg.dark) {
            d.putAll(Map.of("@accentColor", "#2F9C88", "Weir.hover", "#4A4D50", "ToggleButton.selectedBackground", "#245F55", "ToggleButton.toolbar.selectedBackground", "#245F55"));
            select = "#245F55";
            onSelect = "#FFFFFF";
        } else {
            d.putAll(Map.of("@background", "#F7F2E6", "@foreground", "#3A342A", "@componentBackground", "#FFFDF8", "@accentColor", "#1F7A6C",
                    "@disabledForeground", "#786E5D", "Component.borderColor", "#DDD3BE", "Weir.hover", "#EBE3D1", "Table.alternateRowColor", "#FBF7EE",
                    "TableHeader.background", "#F1EADA", "TextField.placeholderForeground", "#786E5D"));
            d.putAll(Map.of("Button.background", "#FFFDF8", "Button.hoverBackground", "#F1EADA", "ScrollBar.track", "#FBF7EE", "ScrollBar.thumb", "#D8CDB6",
                    "TextArea.background", "#FFFDF8", "TextArea.inactiveBackground", "#FFFDF8", "TitlePane.background", "@background", "MenuBar.background", "@background",
                    "ToggleButton.selectedBackground", "#CFE4DB", "ToggleButton.toolbar.selectedBackground", "#CFE4DB"));
            select = "#D5E8E0";
            onSelect = "#24322D";
        }
        for (String c : new String[]{"Table", "List", "Tree"})
            for (String k : new String[]{"selection", "selectionInactive"}) {
                d.put(c + "." + k + "Background", select);
                d.put(c + "." + k + "Foreground", onSelect);
            }
        String font = firstFont("Microsoft JhengHei UI", "Noto Sans CJK TC", "Noto Sans TC");
        FlatLaf.setPreferredFontFamily(System.getProperty("os.name").startsWith("Mac") ? null : font);
        d.putAll(Map.of("defaultFont", "+2", "h3.font", "bold +2", "h4.font", "bold"));
        FlatLaf laf = cfg.dark ? new FlatDarkLaf() : new FlatLightLaf();
        laf.setExtraDefaults(d);
        FlatLaf.setup(laf);
        FlatLaf.updateUI();
    }
    private static String firstFont(String... names) {
        Set<String> have = new HashSet<>(Arrays.asList(GraphicsEnvironment.getLocalGraphicsEnvironment().getAvailableFontFamilyNames(Locale.ROOT)));
        for (String n : names) if (have.contains(n)) return n;
        return null;
    }
    /** Marks the main action of a page. */
    static void primary(JButton b) {
        b.putClientProperty("FlatLaf.style", "background: $Component.accentColor; foreground: #fff; hoverBackground: lighten($Component.accentColor,6%);"
                + "borderColor: $Component.accentColor; hoverBorderColor: $Component.accentColor; disabledBackground: $Weir.hover");
    }

    private JMenuBar menu() {
        JMenuBar m = new JMenuBar();
        JMenu f = new JMenu("Project");
        item(f, "Open...", KeyEvent.VK_O, this::openProject);
        item(f, "Save as...", KeyEvent.VK_S, this::save);
        f.addSeparator();
        item(f, "Quit", KeyEvent.VK_Q, this::quit);
        JMenu v = new JMenu("View");
        int k = KeyEvent.VK_1;
        for (String n : nav.keySet()) item(v, n, k++, () -> show(n));
        v.addSeparator();
        item(v, "Toggle dark / light", 0, () -> { cfg.dark = !cfg.dark; cfg.save(); theme(); });
        item(v, "Event log", 0, () -> {
            JTextArea t = new JTextArea(Log.all(), 24, 90);
            t.setEditable(false);
            JOptionPane.showMessageDialog(frame, new JScrollPane(t), "Event log", JOptionPane.PLAIN_MESSAGE);
        });
        m.add(f);
        m.add(v);
        return m;
    }
    static JMenuItem item(JComponent menu, String name, int key, Runnable r) {
        JMenuItem i = new JMenuItem(name);
        if (key != 0) i.setAccelerator(KeyStroke.getKeyStroke(key, MENU));
        i.addActionListener(e -> r.run());
        menu.add(i);
        return i;
    }
    /** Context menu for a text area: send actions first, then editing, then extras. Rebuilt on every opening. */
    static void textMenu(Ui ui, JTextArea a, Consumer<JPopupMenu> first, Consumer<JPopupMenu> last) {
        JPopupMenu m = new JPopupMenu();
        m.addPopupMenuListener(new PopupMenuListener() {
            public void popupMenuWillBecomeInvisible(PopupMenuEvent e) { }
            public void popupMenuCanceled(PopupMenuEvent e) { }
            public void popupMenuWillBecomeVisible(PopupMenuEvent e) {
                m.removeAll();
                String sel = a.getSelectedText();
                boolean some = sel != null && !sel.isEmpty(), any = a.getDocument().getLength() > 0;
                String text = some ? sel : a.getText(), what = some ? "Send selection to " : "Send text to ";
                first.accept(m);
                item(m, what + "Codec", 0, () -> { ui.codec.input(text); ui.show("Codec"); }).setEnabled(any);
                item(m, what + "Compare", 0, () -> { ui.diff.push(text); ui.show("Compare"); }).setEnabled(any);
                m.addSeparator();
                if (a.isEditable()) item(m, "Cut", KeyEvent.VK_X, a::cut).setEnabled(some);
                item(m, "Copy", KeyEvent.VK_C, a::copy).setEnabled(some);
                if (a.isEditable()) item(m, "Paste", KeyEvent.VK_V, a::paste);
                item(m, "Select all", KeyEvent.VK_A, () -> { a.requestFocusInWindow(); a.selectAll(); }).setEnabled(any);
                int n = m.getComponentCount();
                last.accept(m);
                if (m.getComponentCount() > n) m.insert(new JPopupMenu.Separator(), n);
            }
        });
        m.add(new JMenuItem(" ")); // an empty menu would never open
        a.setComponentPopupMenu(m);
    }

    private boolean save() {
        Path p = chooseSave("project.weir", "weir");
        if (p == null) return false;
        replay.save();
        try { store.saveAs(p); Log.add("Saved " + p); refreshStatus(); return true; }
        catch (IOException e) { error("Could not save: " + e.getMessage()); return false; }
    }
    private void openProject() {
        JFileChooser c = new JFileChooser();
        c.setFileFilter(new FileNameExtensionFilter("Weir project", "weir"));
        if (c.showOpenDialog(frame) != JFileChooser.APPROVE_OPTION || !confirmTemp()) return;
        try {
            Store n = new Store(c.getSelectedFile().toPath()), old = store;
            replay.save();
            store = n;
            attach();
            old.close();
        } catch (IOException | RuntimeException e) { error("Could not open: " + e.getMessage()); }
    }
    /** Offers to keep an unsaved session. False means the user cancelled. */
    private boolean confirmTemp() {
        if (!store.temporary || store.list().isEmpty()) return true;
        int r = JOptionPane.showOptionDialog(frame, "The captured traffic has not been saved.", "Weir", JOptionPane.DEFAULT_OPTION, JOptionPane.QUESTION_MESSAGE, null,
                new String[]{"Save...", "Don't save", "Cancel"}, "Save...");
        return r == 1 || (r == 0 && save());
    }
    private void quit() {
        if (!confirmTemp()) return;
        browser.close();
        proxy.stop();
        replay.save();
        try { store.close(); } catch (IOException e) { /* exiting */ }
        System.exit(0);
    }

    // ---- shared helpers ----
    void error(String s) { JOptionPane.showMessageDialog(frame, s, "Weir", JOptionPane.ERROR_MESSAGE); }
    Path chooseSave(String name, String ext) {
        JFileChooser c = new JFileChooser();
        c.setSelectedFile(new java.io.File(name));
        if (c.showSaveDialog(frame) != JFileChooser.APPROVE_OPTION) return null;
        Path p = c.getSelectedFile().toPath();
        if (ext != null && !p.toString().endsWith("." + ext)) p = Path.of(p + "." + ext);
        if (Files.exists(p) && JOptionPane.showConfirmDialog(frame, p.getFileName() + " already exists. Overwrite it?", "Weir", JOptionPane.YES_NO_OPTION) != 0) return null;
        return p;
    }
    void export(String name, byte[] data) {
        Path p = chooseSave(name, null);
        if (p != null) try { Files.write(p, data); Log.add("Exported " + p); } catch (IOException e) { error("Could not export: " + e.getMessage()); }
    }
    static Font mono() {
        String n = firstFont("Cascadia Mono", "Consolas", "SF Mono", "Menlo", "JetBrains Mono", "Noto Sans Mono");
        Font f = UIManager.getFont("defaultFont");
        // StyleContext adds the system fallback fonts that Chinese text needs
        return javax.swing.text.StyleContext.getDefaultStyleContext().getFont(n == null ? Font.MONOSPACED : n, Font.PLAIN, 14)
                .deriveFont(f == null ? 14f : f.getSize2D()); // a plain Font, so theme changes do not replace it
    }
    static void key(JComponent c, KeyStroke k, int when, Runnable r) {
        String id = k.toString();
        c.getInputMap(when).put(k, id);
        c.getActionMap().put(id, new AbstractAction() { public void actionPerformed(ActionEvent e) { r.run(); } });
    }
    static DocumentListener onEdit(Runnable r) {
        return new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { r.run(); }
            public void removeUpdate(DocumentEvent e) { r.run(); }
            public void changedUpdate(DocumentEvent e) { }
        };
    }
    static JButton button(String t, Runnable r) {
        JButton b = new JButton(t);
        b.addActionListener(e -> r.run());
        return b;
    }
    static JSplitPane split(int dir, Component a, Component b, double w) {
        JSplitPane s = new JSplitPane(dir, a, b);
        s.setResizeWeight(w);
        s.setContinuousLayout(true);
        a.setMinimumSize(new Dimension(80, 60));
        b.setMinimumSize(new Dimension(80, 60));
        return s;
    }
    static JPanel row(Component... cs) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        for (Component c : cs) p.add(c);
        return p;
    }
    static void copy(String s) { Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(s), null); }
    static String size(long n) { return n < 1024 ? n + " B" : n < 1 << 20 ? String.format("%.1f KB", n / 1024.0) : String.format("%.1f MB", n / 1048576.0); }
    static void popup(JTable t, JPopupMenu m) {
        t.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { show(e); }
            @Override public void mouseReleased(MouseEvent e) { show(e); }
            void show(MouseEvent e) {
                if (!e.isPopupTrigger()) return;
                int r = t.rowAtPoint(e.getPoint());
                if (r < 0) return;
                if (!t.isRowSelected(r)) t.setRowSelectionInterval(r, r);
                m.show(t, e.getX(), e.getY());
            }
        });
    }
    /** Target fields shared by the replay and fuzz editors. */
    static final class TargetBar extends JPanel {
        final JTextField host = new JTextField(16), sni = new JTextField(10);
        final JSpinner port = new JSpinner(new SpinnerNumberModel(443, 1, 65535, 1));
        final JCheckBox tls = new JCheckBox("TLS", true);
        TargetBar() {
            super(new FlowLayout(FlowLayout.LEFT, 6, 4));
            port.setEditor(new JSpinner.NumberEditor(port, "#"));
            sni.putClientProperty("JTextField.placeholderText", "Same as host");
            for (Component c : new Component[]{new JLabel("Host"), host, new JLabel("Port"), port, tls, new JLabel("SNI"), sni}) add(c);
        }
        void set(Upstream.Target t) {
            host.setText(t.host());
            port.setValue(t.port());
            tls.setSelected(t.tls());
            sni.setText(t.sni() == null || t.sni().equalsIgnoreCase(t.host()) ? "" : t.sni());
        }
        Upstream.Target get() {
            try { port.commitEdit(); } catch (java.text.ParseException e) { /* keep last valid port */ }
            String s = sni.getText().trim();
            return new Upstream.Target(host.getText().trim(), (Integer) port.getValue(), tls.isSelected(), s.isEmpty() ? null : s);
        }
    }
}
