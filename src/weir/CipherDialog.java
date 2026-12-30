package weir;

import java.awt.*;
import java.util.*;
import java.util.List;
import javax.swing.*;
import javax.swing.table.*;

/** Checklist of every cipher suite this Java runtime can speak. */
final class CipherDialog {
    /** Returns the new choice (empty means default), or null when cancelled. */
    static List<String> choose(Component parent, List<String> current) {
        List<String> all = Net.supportedCiphers();
        Set<String> on = new HashSet<>(current.isEmpty() ? Net.defaultCiphers() : current);
        AbstractTableModel m = new AbstractTableModel() {
            public int getRowCount() { return all.size(); }
            public int getColumnCount() { return 3; }
            @Override public String getColumnName(int c) { return new String[]{"On", "Cipher suite", "Weakness"}[c]; }
            @Override public Class<?> getColumnClass(int c) { return c == 0 ? Boolean.class : String.class; }
            @Override public boolean isCellEditable(int r, int c) { return c == 0; }
            public Object getValueAt(int r, int c) { return c == 0 ? (Object) on.contains(all.get(r)) : c == 1 ? all.get(r) : Net.weakness(all.get(r)); }
            @Override public void setValueAt(Object v, int r, int c) { if ((Boolean) v) on.add(all.get(r)); else on.remove(all.get(r)); }
        };
        JTable t = new JTable(m);
        TableRowSorter<AbstractTableModel> sorter = new TableRowSorter<>(m);
        t.setRowSorter(sorter);
        t.setRowHeight(26);
        t.getColumnModel().getColumn(0).setMaxWidth(50);
        t.getColumnModel().getColumn(1).setPreferredWidth(400);
        t.getColumnModel().getColumn(2).setPreferredWidth(230);
        JTextField filter = new JTextField(16);
        filter.putClientProperty("JTextField.placeholderText", "Filter, e.g. RC4 or CBC");
        filter.getDocument().addDocumentListener(Ui.onEdit(() -> {
            String q = filter.getText().trim().toLowerCase(Locale.ROOT);
            sorter.setRowFilter(new RowFilter<>() {
                @Override public boolean include(Entry<? extends AbstractTableModel, ? extends Integer> e) {
                    return (e.getStringValue(1) + " " + e.getStringValue(2)).toLowerCase(Locale.ROOT).contains(q);
                }
            });
        }));
        JPanel p = new JPanel(new BorderLayout());
        p.add(Ui.row(filter, Ui.button("Tick shown", () -> { shown(t, all, on, true); m.fireTableDataChanged(); }),
                Ui.button("Untick shown", () -> { shown(t, all, on, false); m.fireTableDataChanged(); }),
                Ui.button("Default", () -> { on.clear(); on.addAll(Net.defaultCiphers()); m.fireTableDataChanged(); })), BorderLayout.NORTH);
        JScrollPane s = new JScrollPane(t);
        s.setPreferredSize(new Dimension(740, 440));
        p.add(s);
        while (JOptionPane.showConfirmDialog(parent, p, "Cipher suites", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION) {
            List<String> r = all.stream().filter(on::contains).toList();
            if (!r.isEmpty()) return r.equals(Net.defaultCiphers()) ? List.of() : r;
            JOptionPane.showMessageDialog(parent, "Tick at least one cipher suite.", "Weir", JOptionPane.WARNING_MESSAGE);
        }
        return null;
    }
    private static void shown(JTable t, List<String> all, Set<String> on, boolean add) {
        for (int i = 0; i < t.getRowCount(); i++) {
            String c = all.get(t.convertRowIndexToModel(i));
            if (add) on.add(c); else on.remove(c);
        }
    }
}
