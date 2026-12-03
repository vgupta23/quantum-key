package quantumkey;

import java.awt.BorderLayout;
import java.awt.Cursor;
import java.io.IOException;
import java.nio.file.Path;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SwingWorker;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import org.bouncycastle.openpgp.api.OpenPGPKey;

/** Main window: toolbar plus separate tabs for private (secret) and public keys. */
public final class MainFrame extends JFrame {
    private static final String[] COLUMNS =
            {"User ID", "Key ID", "Algorithm", "Ver", "Created", "Expires", "Fingerprint", "PQ-safe"};

    private KeyringStore store;
    private final KeyTableModel privateModel = new KeyTableModel();
    private final KeyTableModel publicModel = new KeyTableModel();
    private final JTable privateTable = new JTable(privateModel);
    private final JTable publicTable = new JTable(publicModel);
    private final JTabbedPane tabs = new JTabbedPane();
    private final JLabel status = new JLabel(" ");

    public MainFrame(Path dir) {
        super("Quantum Key");
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        try {
            store = new KeyringStore(dir);
        } catch (IOException e) {
            showError("Cannot open keyring folder " + dir, e);
            store = null;
        }

        JButton gen = new JButton("Generate Key…");
        JButton imp = new JButton("Import Keys…");
        JButton exp = new JButton("Export Public Key(s)…");
        JButton refresh = new JButton("Refresh");
        JButton folder = new JButton("Keyring Folder…");
        gen.addActionListener(e -> generate());
        imp.addActionListener(e -> importKeys());
        exp.addActionListener(e -> exportSelected());
        refresh.addActionListener(e -> reload());
        folder.addActionListener(e -> chooseFolder());
        JPanel bar = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.LEFT));
        for (JButton b : new JButton[] {gen, imp, exp, refresh, folder}) bar.add(b);

        configure(privateTable);
        configure(publicTable);
        tabs.addTab("Private Keys", new JScrollPane(privateTable));
        tabs.addTab("Public Keys", new JScrollPane(publicTable));

        add(bar, BorderLayout.NORTH);
        add(tabs, BorderLayout.CENTER);
        add(status, BorderLayout.SOUTH);
        setSize(1100, 480);
        setLocationRelativeTo(null);
        reload();
    }

    private static void configure(JTable table) {
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setAutoCreateRowSorter(true);
        table.setFillsViewportHeight(true);
        int[] widths = {200, 140, 170, 35, 90, 90, 330, 65};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.getColumnModel().getColumn(7).setCellRenderer(new DefaultTableCellRenderer() {
            @Override
            public java.awt.Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean foc, int r, int c) {
                java.awt.Component comp = super.getTableCellRendererComponent(t, v, sel, foc, r, c);
                if (!sel) comp.setForeground("NO".equals(v) ? new java.awt.Color(0xB00020) : new java.awt.Color(0x1B7F3B));
                return comp;
            }
        });
        table.getColumnModel().getColumn(6).setCellRenderer(new DefaultTableCellRenderer() {
            { setFont(new java.awt.Font(java.awt.Font.MONOSPACED, java.awt.Font.PLAIN, 11)); }
        });
    }

    private void reload() {
        if (store == null) return;
        try {
            List<KeyRow> rows = store.list();
            List<KeyRow> sec = rows.stream().filter(r -> "SEC".equals(r.type())).toList();
            List<KeyRow> pub = rows.stream().filter(r -> !"SEC".equals(r.type())).toList();
            privateModel.setRows(sec);
            publicModel.setRows(pub);
            tabs.setTitleAt(0, "Private Keys (" + sec.size() + ")");
            tabs.setTitleAt(1, "Public Keys (" + pub.size() + ")");
            status.setText(" " + rows.size() + " key entries in " + store.dir()
                    + "   (secret: " + KeyringStore.SECRING + ", public: " + KeyringStore.PUBRING + ")");
        } catch (IOException e) {
            privateModel.setRows(List.of());
            publicModel.setRows(List.of());
            status.setText(" Could not read keyrings");
            showError("Could not read keyrings in " + store.dir(), e);
        }
    }

    private void chooseFolder() {
        JFileChooser fc = new JFileChooser(store == null ? null : store.dir().toFile());
        fc.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        fc.setDialogTitle("Choose keyring folder");
        if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        try {
            store = new KeyringStore(fc.getSelectedFile().toPath());
        } catch (IOException e) {
            showError("Cannot use that folder", e);
            return;
        }
        reload();
    }

    private void generate() {
        if (store == null) return;
        GenerateDialog.show(this).ifPresent(req -> {
            setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
            status.setText(" Generating " + req.algorithm().displayName() + "… (large keys can take a while)");
            KeyringStore target = store;
            new SwingWorker<OpenPGPKey, Void>() {
                @Override
                protected OpenPGPKey doInBackground() throws Exception {
                    try {
                        OpenPGPKey key = KeyGenerator.generate(req.algorithm(), req.userId(), req.passphrase());
                        target.addKey(key);
                        return key;
                    } finally {
                        Arrays.fill(req.passphrase(), '\0');
                    }
                }

                @Override
                protected void done() {
                    setCursor(Cursor.getDefaultCursor());
                    try {
                        get();
                        reload();
                    } catch (Exception e) {
                        reload();
                        showError("Key generation failed", e.getCause() != null ? e.getCause() : e);
                    }
                }
            }.execute();
        });
    }

    private void importKeys() {
        if (store == null) return;
        JFileChooser fc = new JFileChooser();
        fc.setDialogTitle("Import OpenPGP keys (binary or ASCII-armored)");
        fc.setMultiSelectionEnabled(true);
        if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        int total = 0;
        List<String> problems = new ArrayList<>();
        for (java.io.File f : fc.getSelectedFiles()) {
            try {
                total += KeyTransfer.importFile(store, f.toPath());
            } catch (IOException e) {
                problems.add(e.getMessage());
            }
        }
        reload();
        if (!problems.isEmpty()) {
            JOptionPane.showMessageDialog(this, String.join("\n", problems), "Import problems", JOptionPane.ERROR_MESSAGE);
        }
        if (total > 0) status.setText(" Imported " + total + " key(s)");
    }

    private void exportSelected() {
        if (store == null) return;
        Set<String> fingerprints = new LinkedHashSet<>();
        boolean onPrivate = tabs.getSelectedIndex() == 0;
        JTable table = onPrivate ? privateTable : publicTable;
        KeyTableModel model = onPrivate ? privateModel : publicModel;
        for (int viewRow : table.getSelectedRows()) {
            fingerprints.add(model.rowAt(table.convertRowIndexToModel(viewRow)).fingerprint());
        }
        if (fingerprints.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Select one or more keys in the current tab first.",
                    "Export Public Key(s)", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser fc = new JFileChooser();
        fc.setDialogTitle("Export public key(s) — private keys are never exported");
        fc.setSelectedFile(new java.io.File("public-keys.asc"));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path target = fc.getSelectedFile().toPath();
        if (java.nio.file.Files.exists(target) && JOptionPane.showConfirmDialog(this,
                target.getFileName() + " exists. Overwrite?", "Export", JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) {
            return;
        }
        try {
            KeyTransfer.exportPublic(store, fingerprints, target);
            status.setText(" Exported " + fingerprints.size() + " public key(s) to " + target);
        } catch (IOException | RuntimeException e) {
            showError("Export failed", e);
        }
    }

    private void showError(String message, Throwable t) {
        JOptionPane.showMessageDialog(this, message + "\n" + t.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
    }

    private static final class KeyTableModel extends AbstractTableModel {
        private List<KeyRow> rows = List.of();
        private final SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd");

        void setRows(List<KeyRow> rows) {
            this.rows = rows;
            fireTableDataChanged();
        }

        KeyRow rowAt(int i) { return rows.get(i); }
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLUMNS.length; }
        @Override public String getColumnName(int c) { return COLUMNS[c]; }

        @Override
        public Object getValueAt(int r, int c) {
            KeyRow k = rows.get(r);
            return switch (c) {
                case 0 -> k.userId();
                case 1 -> k.keyId();
                case 2 -> k.algorithm();
                case 3 -> k.version();
                case 4 -> date(k.created());
                case 5 -> k.expires() == null ? "never" : date(k.expires());
                case 6 -> k.fingerprint();
                default -> k.quantumResilient() ? "yes" : "NO";
            };
        }

        private String date(Date d) { return fmt.format(d); }
    }
}
