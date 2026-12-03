package quantumkey;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.Arrays;
import java.util.Optional;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;
import javax.swing.event.DocumentListener;

/** Modal dialog asking for user ID, algorithm and passphrase. */
public final class GenerateDialog extends JDialog {
    public record Request(String userId, Algorithm algorithm, char[] passphrase) {}

    static final String WARNING_TEXT =
            "<html>This algorithm is <b>NOT quantum-resilient</b>.<br>"
                    + "Keys like this can be broken by a future quantum computer.<br><br>"
                    + "Continue anyway?</html>";

    private final JTextField userId = new JTextField(28);
    private final JComboBox<Algorithm> algorithm = new JComboBox<>(Algorithm.values());
    private final JPasswordField pass = new JPasswordField(28);
    private final JPasswordField confirm = new JPasswordField(28);
    private final JLabel hint = new JLabel(" ");
    private final JLabel error = new JLabel(" ");
    private final JButton ok = new JButton("Generate");
    private Request result;

    private GenerateDialog(Component parent) {
        super(javax.swing.SwingUtilities.getWindowAncestor(parent), "Generate Key", ModalityType.APPLICATION_MODAL);
        algorithm.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> l, Object v, int i, boolean s, boolean f) {
                return super.getListCellRendererComponent(l, ((Algorithm) v).menuLabel(), i, s, f);
            }
        });

        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(4, 6, 4, 6);
        c.anchor = GridBagConstraints.WEST;
        addRow(form, c, 0, "User ID (name <email>):", userId);
        addRow(form, c, 1, "Algorithm:", algorithm);
        c.gridx = 1; c.gridy = 2; form.add(hint, c);
        addRow(form, c, 3, "Passphrase:", pass);
        addRow(form, c, 4, "Confirm passphrase:", confirm);
        c.gridx = 1; c.gridy = 5; form.add(error, c);
        error.setForeground(new java.awt.Color(0xB00020));

        JButton cancel = new JButton("Cancel");
        JPanel buttons = new JPanel();
        buttons.add(cancel);
        buttons.add(ok);
        setLayout(new BorderLayout());
        add(form, BorderLayout.CENTER);
        add(buttons, BorderLayout.SOUTH);

        DocumentListener dl = (SimpleDocumentListener) this::refresh;
        userId.getDocument().addDocumentListener(dl);
        pass.getDocument().addDocumentListener(dl);
        confirm.getDocument().addDocumentListener(dl);
        algorithm.addActionListener(e -> refresh());
        cancel.addActionListener(e -> dispose());
        ok.addActionListener(e -> accept());
        getRootPane().setDefaultButton(ok);
        refresh();
        pack();
        setLocationRelativeTo(parent);
    }

    private static void addRow(JPanel p, GridBagConstraints c, int row, String label, Component field) {
        c.gridx = 0; c.gridy = row; p.add(new JLabel(label), c);
        c.gridx = 1; p.add(field, c);
    }

    private void refresh() {
        Algorithm a = (Algorithm) algorithm.getSelectedItem();
        hint.setText(a == null ? " " : "<html><i>" + hintFor(a) + "</i></html>");
        Optional<String> problem = validate(userId.getText(), pass.getPassword(), confirm.getPassword());
        boolean typed = pass.getPassword().length > 0 || confirm.getPassword().length > 0;
        error.setText(problem.isPresent() && typed && !userId.getText().isBlank() ? problem.get() : " ");
        ok.setEnabled(problem.isEmpty());
    }

    static String hintFor(Algorithm a) {
        if (a.quantumResilient()) {
            return "Post-quantum. Needs OpenPGP software with post-quantum support (not GnuPG 2.5).";
        }
        if (a == Algorithm.ED25519_X25519 || a == Algorithm.ED448_X448) {
            return "Not quantum-resilient. RFC 9580 keys: not readable by GnuPG 2.5.";
        }
        return "Not quantum-resilient. Most widely compatible choice.";
    }

    private void accept() {
        Algorithm a = (Algorithm) algorithm.getSelectedItem();
        if (needsQuantumWarning(a)) {
            int choice = JOptionPane.showConfirmDialog(this, WARNING_TEXT, "Not quantum-resilient",
                    JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (choice != JOptionPane.YES_OPTION) return;
        }
        result = new Request(userId.getText().trim(), a, pass.getPassword());
        Arrays.fill(confirm.getPassword(), '\0');
        dispose();
    }

    public static boolean needsQuantumWarning(Algorithm a) {
        return !a.quantumResilient();
    }

    /** Returns an error message, or empty if the input is acceptable. */
    public static Optional<String> validate(String userId, char[] pass, char[] confirm) {
        if (userId == null || userId.isBlank()) return Optional.of("User ID is required");
        if (pass == null || pass.length == 0) return Optional.of("Passphrase is required");
        if (!Arrays.equals(pass, confirm)) return Optional.of("Passphrases do not match");
        return Optional.empty();
    }

    /** Shows the dialog; returns empty if cancelled. The caller must wipe the returned passphrase. */
    public static Optional<Request> show(Component parent) {
        GenerateDialog d = new GenerateDialog(parent);
        d.setVisible(true);
        return Optional.ofNullable(d.result);
    }

    @FunctionalInterface
    private interface SimpleDocumentListener extends DocumentListener {
        void changed();
        @Override default void insertUpdate(javax.swing.event.DocumentEvent e) { changed(); }
        @Override default void removeUpdate(javax.swing.event.DocumentEvent e) { changed(); }
        @Override default void changedUpdate(javax.swing.event.DocumentEvent e) { changed(); }
    }
}
