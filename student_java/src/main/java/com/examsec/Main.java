package com.examsec;

import javax.swing.SwingUtilities;

/**
 * Entrypoint for the ExamSec Student Kiosk application.
 */
public class Main {
    public static void main(String[] args) {
        AppConfig config = AppConfig.load();
        AppConfig.CliOptions options = AppConfig.parseCli(args);
        TamperGuard tamperGuard = new TamperGuard(AppConfig.getPrivateStorageDir());

        // Wipe any encrypted package remaining from a prior force-close or crash
        boolean leftoverFound = tamperGuard.cleanupStartupLeftovers();

        Runtime.getRuntime().addShutdownHook(new Thread(tamperGuard::wipeTrackedPackage, "ShutdownWipeHook"));

        SwingUtilities.invokeLater(() -> {
            LoginFrame frame = new LoginFrame(config, tamperGuard, leftoverFound, options);
            frame.setVisible(true);
        });
    }
}
