package quantumkey;

import java.nio.file.Path;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;

public final class Main {
    private Main() {}

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
            // fall back to the default look and feel
        }
        Path dir = args.length > 0
                ? Path.of(args[0])
                : Path.of(System.getProperty("user.home"), ".quantum-key");
        SwingUtilities.invokeLater(() -> new MainFrame(dir).setVisible(true));
    }
}
