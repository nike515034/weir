package weir;

import java.awt.*;
import java.awt.event.KeyEvent;
import java.util.List;
import javax.swing.*;

/** Queue of held messages with an editor for the selected one. */
final class InterceptPanel extends JPanel {
    private final Ui ui;
    private final DefaultListModel<Intercept.Held> items = new DefaultListModel<>();
    private final JList<Intercept.Held> list = new JList<>(items);
    private final MessageView view = new MessageView("Message", true);
    private final JToggleButton reqs = new JToggleButton("Intercept requests"), resps = new JToggleButton("Intercept responses");
    private final JCheckBox fix = new JCheckBox("Update Content-Length", true), scope;
    private final JButton forward, both, drop;
    private final JCheckBox files;
    private Intercept.Held current;

    InterceptPanel(Ui ui) {
        super(new BorderLayout());
        this.ui = ui;
        scope = new JCheckBox("In scope only", ui.cfg.interceptScopeOnly);
        reqs.addActionListener(e -> { ui.cfg.interceptRequests = reqs.isSelected(); if (!reqs.isSelected()) ui.hold.releaseAll(false); });
        resps.addActionListener(e -> { ui.cfg.interceptResponses = resps.isSelected(); if (!resps.isSelected()) ui.hold.releaseAll(true); });
        scope.addActionListener(e -> { ui.cfg.interceptScopeOnly = scope.isSelected(); ui.cfg.save(); });
        files = new JCheckBox("Static files too", ui.cfg.interceptStatic);
        files.addActionListener(e -> { ui.cfg.interceptStatic = files.isSelected(); ui.cfg.save(); });
        Runnable go = () -> { if (current != null) { byte[] d = view.get(); current.forward(fix.isSelected() ? Http.fixContentLength(d) : d); } };
        forward = Ui.button("Forward", go);
        both = Ui.button("Forward, hold response", () -> { if (current != null && !current.response) { current.responseToo = true; go.run(); } });
        Ui.primary(forward);
        forward.setToolTipText("Ctrl/Cmd + Enter");
        drop = Ui.button("Drop", () -> { if (current != null) current.drop(); });
        Ui.key(this, KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, Ui.MENU), WHEN_ANCESTOR_OF_FOCUSED_COMPONENT, forward::doClick);
        add(Ui.row(reqs, resps, scope, files, fix, forward, both, drop), BorderLayout.NORTH);
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.setFixedCellHeight(26);
        list.setCellRenderer(new DefaultListCellRenderer() {
            @Override public Component getListCellRendererComponent(JList<?> l, Object v, int i, boolean s, boolean f) {
                Intercept.Held h = (Intercept.Held) v;
                return super.getListCellRendererComponent(l, (h.response ? "← " : "→ ") + h.title, i, s, false);
            }
        });
        list.addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) select(); });
        JSplitPane s = Ui.split(JSplitPane.VERTICAL_SPLIT, new JScrollPane(list), view, 0.2);
        s.setDividerLocation(150);
        add(s);
        ui.hold.onChange = () -> SwingUtilities.invokeLater(this::sync);
        view.menu(ui, () -> current == null ? null : current.target, () -> current == null ? null : current.response ? current.request : view.get(), () -> Net.GLOBAL);
        select();
    }
    /** Reconciles the list in place so the message being edited keeps its selection and text. */
    private void sync() {
        List<Intercept.Held> now = ui.hold.list();
        for (int i = items.size() - 1; i >= 0; i--) if (!now.contains(items.get(i))) items.remove(i);
        for (Intercept.Held h : now) if (!items.contains(h)) items.addElement(h);
        if (list.getSelectedIndex() < 0 && !items.isEmpty()) list.setSelectedIndex(0);
        ui.badge(items.size());
        select();
    }
    private void select() {
        Intercept.Held h = list.getSelectedValue();
        forward.setEnabled(h != null);
        drop.setEnabled(h != null);
        both.setEnabled(h != null && !h.response);
        if (h == current) return;
        current = h;
        view.set(h == null ? new byte[0] : h.data, h != null && h.response);
    }
}
