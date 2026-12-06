package com.examsec;

import com.google.gson.JsonObject;

import javax.crypto.AEADBadTagException;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.KeyEventDispatcher;
import java.awt.KeyboardFocusManager;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.KeyEvent;
import java.security.MessageDigest;
import java.util.List;

/**
 * Kiosk-mode student login, environment pre-check blocker, server connect, countdown, and key unlock frame.
 */
public class LoginFrame extends JFrame implements NetworkClient.Listener {
    private static final String CARD_LOGIN = "LOGIN";
    private static final String CARD_RED_BLOCKER = "RED_BLOCKER";
    private static final String CARD_CONNECT = "CONNECT";
    private static final String CARD_LOBBY = "LOBBY";

    private final AppConfig config;
    private final PrecheckService precheckService;
    private final TamperGuard tamperGuard;
    private final TimerService timerService;
    private final boolean crashLeftoverOnStartup;

    private final CardLayout cardLayout = new CardLayout();
    private final JPanel rootCards = new JPanel(cardLayout);

    // Login inputs
    private final JTextField txtStudentId = new JTextField(20);
    private final JPasswordField txtPin = new JPasswordField(20);
    private final JLabel lblCrashWarning = new JLabel("");

    // Red blocker components
    private final JTextArea txtBlockerIssues = new JTextArea();

    // Connect inputs
    private final JTextField txtAdminIp = new JTextField(20);
    private final JTextField txtAdminPort = new JTextField(8);
    private final JLabel lblConnectStatus = new JLabel("Environment OK — Ready to connect to Admin Hotspot.");

    // Lobby / countdown / unlock components
    private final JLabel lblLobbyHeader = new JLabel("Authenticated");
    private final JLabel lblPackageStatus = new JLabel("Waiting for Admin to distribute encrypted paper...");
    private final JLabel lblUnlockCountdown = new JLabel("UNLOCK IN: --:--:--", SwingConstants.CENTER);
    private final JPanel pnlKeyEntry = new JPanel(new GridBagLayout());
    private final JTextField txtExamKey = new JTextField(38);
    private final JButton btnUnlockPaper = new JButton("Decrypt & Open Exam Paper");
    private final JButton btnRequestKey = new JButton("Request Key from Server");
    private final JLabel lblUnlockStatus = new JLabel("Key is held securely on Admin server until unlock time.");

    private NetworkClient networkClient;
    private PdfViewerFrame viewerFrame;

    private volatile String currentStudentId = "";
    private volatile String currentStudentName = "";
    private volatile String currentExamId = "";
    private volatile String expectedFileSha256 = "";
    private volatile long unlockTimestampMs = 0L;
    private volatile int durationMinutes = 60;
    private volatile boolean packageReady = false;
    private volatile boolean keyReleasedByServer = false;
    private volatile boolean examActive = false;
    private volatile boolean passedPrecheckOnce = false;
    private volatile int wrongKeyAttempts = 0;
    private byte[] serverReleasedKey;

    public LoginFrame(AppConfig config, TamperGuard tamperGuard, boolean crashLeftoverOnStartup) {
        this.config = config;
        this.tamperGuard = tamperGuard;
        this.crashLeftoverOnStartup = crashLeftoverOnStartup;
        this.timerService = new TimerService();
        this.precheckService = new PrecheckService(config);

        setTitle("ExamSec Student Kiosk");
        setUndecorated(true);
        setAlwaysOnTop(true);
        setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        setExtendedState(JFrame.MAXIMIZED_BOTH);
        setBounds(getGraphicsConfiguration().getBounds());

        buildCards();
        setContentPane(rootCards);
        installKioskKeyGuards();

        if (crashLeftoverOnStartup) {
            lblCrashWarning.setText("SECURITY NOTICE: Abnormal prior exit detected — leftover package wiped and will be reported.");
        }
        cardLayout.show(rootCards, CARD_LOGIN);
    }

    private void buildCards() {
        rootCards.add(buildLoginCard(), CARD_LOGIN);
        rootCards.add(buildRedBlockerCard(), CARD_RED_BLOCKER);
        rootCards.add(buildConnectCard(), CARD_CONNECT);
        rootCards.add(buildLobbyCard(), CARD_LOBBY);
    }

    private JPanel buildLoginCard() {
        JPanel bg = new JPanel(new GridBagLayout());
        bg.setBackground(new Color(240, 244, 249));

        JPanel card = new JPanel();
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setBackground(Color.WHITE);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(200, 210, 224)),
                BorderFactory.createEmptyBorder(28, 36, 28, 36)
        ));

        JLabel title = new JLabel("Secure Exam Student Kiosk");
        title.setFont(new Font("SansSerif", Font.BOLD, 24));
        title.setAlignmentX(Component.CENTER_ALIGNMENT);
        card.add(title);
        card.add(Box.createVerticalStrut(8));

        JLabel sub = new JLabel("Local Profile Login & Pre-Exam Security Verification");
        sub.setFont(new Font("SansSerif", Font.PLAIN, 13));
        sub.setForeground(new Color(80, 90, 105));
        sub.setAlignmentX(Component.CENTER_ALIGNMENT);
        card.add(sub);
        card.add(Box.createVerticalStrut(12));

        lblCrashWarning.setForeground(new Color(185, 28, 28));
        lblCrashWarning.setFont(new Font("SansSerif", Font.BOLD, 12));
        lblCrashWarning.setAlignmentX(Component.CENTER_ALIGNMENT);
        card.add(lblCrashWarning);
        card.add(Box.createVerticalStrut(14));

        JPanel form = new JPanel(new GridBagLayout());
        form.setOpaque(false);
        GridBagConstraints gc = new GridBagConstraints();
        gc.insets = new Insets(6, 6, 6, 6);
        gc.anchor = GridBagConstraints.WEST;

        gc.gridx = 0; gc.gridy = 0;
        form.add(new JLabel("Student ID:"), gc);
        gc.gridx = 1;
        txtStudentId.setTransferHandler(null);
        form.add(txtStudentId, gc);

        gc.gridx = 0; gc.gridy = 1;
        form.add(new JLabel("6-Digit Enrollment PIN:"), gc);
        gc.gridx = 1;
        txtPin.setTransferHandler(null);
        form.add(txtPin, gc);

        card.add(form);
        card.add(Box.createVerticalStrut(12));

        JTextArea checklist = new JTextArea(
                "Pre-Flight Security Checks (Verified every 2 seconds):\n"
                        + "  • No external USB webcam (ALLOW_INTERNAL_CAMERA=" + config.allowInternalCamera + ")\n"
                        + "  • No external USB HID keyboard connected\n"
                        + "  • No internet connectivity (8.8.8.8, 1.1.1.1, DNS blocked)\n"
                        + "  • No Ethernet / mobile-data / USB tethering adapters active\n"
                        + "  • Clipboard, printing, and disk plaintext storage disabled"
        );
        checklist.setEditable(false);
        checklist.setBackground(new Color(248, 250, 252));
        checklist.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));
        checklist.setFont(new Font("Monospaced", Font.PLAIN, 12));
        card.add(checklist);
        card.add(Box.createVerticalStrut(18));

        JPanel btns = new JPanel();
        btns.setOpaque(false);
        JButton btnProceed = new JButton("Start Environment Pre-Check");
        btnProceed.setFont(new Font("SansSerif", Font.BOLD, 14));
        btnProceed.addActionListener(e -> beginPrecheckPhase());

        JButton btnExit = new JButton("Exit Kiosk");
        btnExit.addActionListener(e -> shutdownKiosk());

        btns.add(btnProceed);
        btns.add(Box.createHorizontalStrut(10));
        btns.add(btnExit);
        card.add(btns);

        bg.add(card);
        return bg;
    }

    private JPanel buildRedBlockerCard() {
        JPanel red = new JPanel(new BorderLayout(20, 20));
        red.setBackground(new Color(175, 18, 18));
        red.setBorder(BorderFactory.createEmptyBorder(60, 80, 60, 80));

        JLabel header = new JLabel("ENVIRONMENT SECURITY CHECK FAILED — LOCKED", SwingConstants.CENTER);
        header.setForeground(Color.WHITE);
        header.setFont(new Font("SansSerif", Font.BOLD, 30));
        red.add(header, BorderLayout.NORTH);

        txtBlockerIssues.setEditable(false);
        txtBlockerIssues.setFocusable(false);
        txtBlockerIssues.setBackground(new Color(130, 12, 12));
        txtBlockerIssues.setForeground(Color.WHITE);
        txtBlockerIssues.setFont(new Font("Monospaced", Font.BOLD, 18));
        txtBlockerIssues.setBorder(BorderFactory.createEmptyBorder(24, 24, 24, 24));
        red.add(new JScrollPane(txtBlockerIssues), BorderLayout.CENTER);

        JLabel footer = new JLabel(
                "Resolve every item above (unplug forbidden USB devices / disconnect internet). Checking every 2 seconds...",
                SwingConstants.CENTER
        );
        footer.setForeground(new Color(255, 230, 230));
        footer.setFont(new Font("SansSerif", Font.BOLD, 16));
        red.add(footer, BorderLayout.SOUTH);
        return red;
    }

    private JPanel buildConnectCard() {
        JPanel bg = new JPanel(new GridBagLayout());
        bg.setBackground(new Color(235, 247, 239));

        JPanel card = new JPanel();
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setBackground(Color.WHITE);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(34, 139, 75), 2),
                BorderFactory.createEmptyBorder(28, 36, 28, 36)
        ));

        JLabel badge = new JLabel("ENVIRONMENT OK");
        badge.setForeground(new Color(19, 115, 51));
        badge.setFont(new Font("SansSerif", Font.BOLD, 24));
        badge.setAlignmentX(Component.CENTER_ALIGNMENT);
        card.add(badge);
        card.add(Box.createVerticalStrut(6));

        lblConnectStatus.setAlignmentX(Component.CENTER_ALIGNMENT);
        card.add(lblConnectStatus);
        card.add(Box.createVerticalStrut(18));

        JPanel form = new JPanel(new GridBagLayout());
        form.setOpaque(false);
        GridBagConstraints gc = new GridBagConstraints();
        gc.insets = new Insets(6, 6, 6, 6);
        gc.anchor = GridBagConstraints.WEST;

        txtAdminIp.setText(config.defaultAdminIp);
        txtAdminPort.setText(String.valueOf(config.serverPort));

        gc.gridx = 0; gc.gridy = 0;
        form.add(new JLabel("Admin Hotspot IP:"), gc);
        gc.gridx = 1;
        form.add(txtAdminIp, gc);

        gc.gridx = 0; gc.gridy = 1;
        form.add(new JLabel("TCP Port:"), gc);
        gc.gridx = 1;
        form.add(txtAdminPort, gc);

        card.add(form);
        card.add(Box.createVerticalStrut(16));

        JPanel btns = new JPanel();
        btns.setOpaque(false);
        JButton btnConnect = new JButton("Connect & Verify Profile with Admin");
        btnConnect.setFont(new Font("SansSerif", Font.BOLD, 14));
        btnConnect.addActionListener(e -> connectToAdmin());

        JButton btnBack = new JButton("Back to Login");
        btnBack.addActionListener(e -> {
            precheckService.stopLoop();
            cardLayout.show(rootCards, CARD_LOGIN);
        });
        btns.add(btnConnect);
        btns.add(Box.createHorizontalStrut(8));
        btns.add(btnBack);
        card.add(btns);

        bg.add(card);
        return bg;
    }

    private JPanel buildLobbyCard() {
        JPanel panel = new JPanel(new BorderLayout(16, 16));
        panel.setBackground(new Color(244, 247, 251));
        panel.setBorder(BorderFactory.createEmptyBorder(30, 50, 30, 50));

        JPanel top = new JPanel(new BorderLayout());
        top.setOpaque(false);
        lblLobbyHeader.setFont(new Font("SansSerif", Font.BOLD, 20));
        top.add(lblLobbyHeader, BorderLayout.WEST);

        JButton btnLogout = new JButton("Logout");
        btnLogout.addActionListener(e -> logoutAndReset("Student logged out from lobby"));
        top.add(btnLogout, BorderLayout.EAST);
        panel.add(top, BorderLayout.NORTH);

        JPanel center = new JPanel();
        center.setLayout(new BoxLayout(center, BoxLayout.Y_AXIS));
        center.setBackground(Color.WHITE);
        center.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(205, 215, 228)),
                BorderFactory.createEmptyBorder(30, 30, 30, 30)
        ));

        lblUnlockCountdown.setFont(new Font("Monospaced", Font.BOLD, 38));
        lblUnlockCountdown.setForeground(new Color(15, 76, 129));
        lblUnlockCountdown.setAlignmentX(Component.CENTER_ALIGNMENT);
        center.add(lblUnlockCountdown);
        center.add(Box.createVerticalStrut(16));

        lblPackageStatus.setFont(new Font("SansSerif", Font.BOLD, 16));
        lblPackageStatus.setAlignmentX(Component.CENTER_ALIGNMENT);
        center.add(lblPackageStatus);
        center.add(Box.createVerticalStrut(12));

        lblUnlockStatus.setFont(new Font("SansSerif", Font.PLAIN, 14));
        lblUnlockStatus.setAlignmentX(Component.CENTER_ALIGNMENT);
        center.add(lblUnlockStatus);
        center.add(Box.createVerticalStrut(16));

        btnRequestKey.setAlignmentX(Component.CENTER_ALIGNMENT);
        btnRequestKey.addActionListener(e -> {
            if (networkClient != null && networkClient.isConnected()) {
                networkClient.sendKeyRequest();
            }
        });
        center.add(btnRequestKey);
        center.add(Box.createVerticalStrut(20));

        pnlKeyEntry.setOpaque(false);
        GridBagConstraints gc = new GridBagConstraints();
        gc.insets = new Insets(6, 6, 6, 6);
        gc.gridx = 0; gc.gridy = 0;
        pnlKeyEntry.add(new JLabel("Enter Exam Key (XXXX-XXXX-...):"), gc);
        gc.gridx = 1;
        txtExamKey.setFont(new Font("Monospaced", Font.BOLD, 14));
        txtExamKey.setTransferHandler(null);
        pnlKeyEntry.add(txtExamKey, gc);
        gc.gridx = 2;
        btnUnlockPaper.addActionListener(e -> attemptDecryptAndOpen());
        pnlKeyEntry.add(btnUnlockPaper, gc);
        pnlKeyEntry.setVisible(false);

        center.add(pnlKeyEntry);
        panel.add(center, BorderLayout.CENTER);
        return panel;
    }

    private void installKioskKeyGuards() {
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(""), null);
        } catch (Exception ignored) {
        }
        KeyEventDispatcher dispatcher = e -> {
            if (!isActive()) return false;
            if (e.getID() == KeyEvent.KEY_PRESSED) {
                int code = e.getKeyCode();
                if ((e.isAltDown() && (code == KeyEvent.VK_F4 || code == KeyEvent.VK_TAB))
                        || code == KeyEvent.VK_PRINTSCREEN
                        || (e.isControlDown() && (code == KeyEvent.VK_P || code == KeyEvent.VK_C
                        || code == KeyEvent.VK_X || code == KeyEvent.VK_V))) {
                    e.consume();
                    return true;
                }
            }
            return false;
        };
        KeyboardFocusManager.getCurrentKeyboardFocusManager().addKeyEventDispatcher(dispatcher);
    }

    private void beginPrecheckPhase() {
        String sid = txtStudentId.getText().trim();
        char[] pinChars = txtPin.getPassword();
        if (sid.isEmpty() || pinChars.length != 6) {
            CryptoService.wipe(pinChars);
            JOptionPane.showMessageDialog(this, "Enter a valid Student ID and 6-digit PIN.");
            return;
        }
        CryptoService.wipe(pinChars);
        currentStudentId = sid;
        passedPrecheckOnce = false;

        precheckService.startLoop(this::onPrecheckResult);
    }

    private void onPrecheckResult(PrecheckService.CheckResult result) {
        SwingUtilities.invokeLater(() -> {
            if (result.passed()) {
                if (networkClient != null && networkClient.isConnected()) {
                    networkClient.sendPrecheckStatus(true, List.of());
                    return;
                }
                if (!passedPrecheckOnce) {
                    passedPrecheckOnce = true;
                    cardLayout.show(rootCards, CARD_CONNECT);
                }
            } else {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < result.issues().size(); i++) {
                    sb.append(i + 1).append(". ").append(result.issues().get(i)).append("\n\n");
                }
                txtBlockerIssues.setText(sb.toString());

                if (networkClient != null && networkClient.isConnected()) {
                    networkClient.sendPrecheckStatus(false, result.issues());
                    if (packageReady || examActive) {
                        handleTamperTermination("Forbidden device or internet detected during exam:\n" + sb);
                        return;
                    }
                }
                passedPrecheckOnce = false;
                cardLayout.show(rootCards, CARD_RED_BLOCKER);
            }
        });
    }

    private void connectToAdmin() {
        String host = txtAdminIp.getText().trim();
        int port;
        try {
            port = Integer.parseInt(txtAdminPort.getText().trim());
        } catch (NumberFormatException e) {
            JOptionPane.showMessageDialog(this, "Invalid TCP port.");
            return;
        }
        char[] pinChars = txtPin.getPassword();
        String pin = new String(pinChars);
        CryptoService.wipe(pinChars);

        lblConnectStatus.setText("Connecting and authenticating via PBKDF2 challenge-response...");
        new Thread(() -> {
            try {
                networkClient = new NetworkClient(config, timerService, tamperGuard, this);
                networkClient.connectAndAuthenticate(host, port, currentStudentId, pin, crashLeftoverOnStartup);
                networkClient.sendPrecheckStatus(true, List.of());
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> {
                    lblConnectStatus.setText("Connection/Auth failed: " + ex.getMessage());
                    JOptionPane.showMessageDialog(this, "Connection failed:\n" + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
                });
            }
        }, "ConnectThread").start();
    }

    private void attemptDecryptAndOpen() {
        if (!packageReady || !keyReleasedByServer || serverReleasedKey == null) {
            JOptionPane.showMessageDialog(this, "Server has not released the exam key yet.");
            return;
        }
        String entered = txtExamKey.getText().trim();
        byte[] enteredKey = null;
        try {
            enteredKey = CryptoService.decodeGroupedBase32(entered);
            if (!MessageDigest.isEqual(enteredKey, serverReleasedKey)) {
                throw new AEADBadTagException("Entered key does not match released exam key.");
            }
            byte[] pkgBytes = tamperGuard.readVerifiedPackageBytes();
            byte[] decryptedPdf = CryptoService.decryptAesGcm(pkgBytes, enteredKey);
            CryptoService.wipe(pkgBytes);

            String actualFileSha = CryptoService.sha256Hex(decryptedPdf);
            if (!expectedFileSha256.isEmpty() && !actualFileSha.equals(expectedFileSha256)) {
                CryptoService.wipe(decryptedPdf);
                networkClient.sendTamper("Decrypted paper SHA-256 mismatch against admin chain record");
                handleTamperTermination("Decrypted SHA-256 verification failed!");
                return;
            }

            // Key verified; wipe key copies from memory before opening viewer
            CryptoService.wipe(enteredKey);
            CryptoService.wipe(serverReleasedKey);
            serverReleasedKey = null;
            txtExamKey.setText("");

            examActive = true;
            networkClient.sendPaperOpened();

            viewerFrame = new PdfViewerFrame(
                    decryptedPdf,
                    currentStudentId,
                    currentStudentName,
                    currentExamId,
                    () -> logoutAndReset("Student finished exam")
            );
            setVisible(false);
            viewerFrame.setVisible(true);

            timerService.startExamTimer(
                    secLeft -> {
                        if (viewerFrame != null) viewerFrame.updateRemainingSeconds(secLeft);
                    },
                    () -> SwingUtilities.invokeLater(this::handleExamTimeout)
            );
        } catch (AEADBadTagException | IllegalArgumentException badKey) {
            CryptoService.wipe(enteredKey);
            wrongKeyAttempts++;
            networkClient.sendWrongKey("Attempt " + wrongKeyAttempts + ": " + badKey.getMessage());
            int left = Math.max(0, config.maxWrongAttempts - wrongKeyAttempts);
            lblUnlockStatus.setText("Invalid exam key! Attempts remaining: " + left);
            JOptionPane.showMessageDialog(this, "Invalid Exam Key (" + left + " attempt(s) remaining).", "Wrong Key", JOptionPane.WARNING_MESSAGE);
            if (wrongKeyAttempts >= config.maxWrongAttempts) {
                handleTamperTermination("Maximum wrong exam key attempts (" + config.maxWrongAttempts + ") exceeded.");
            }
        } catch (Exception ex) {
            CryptoService.wipe(enteredKey);
            networkClient.sendTamper("Package read/decryption failure: " + ex.getMessage());
            handleTamperTermination("Tamper / package corruption detected: " + ex.getMessage());
        }
    }

    private void handleExamTimeout() {
        examActive = false;
        if (viewerFrame != null) {
            viewerFrame.closeAndWipe();
            viewerFrame = null;
        }
        tamperGuard.wipeTrackedPackage();
        if (networkClient != null && networkClient.isConnected()) {
            networkClient.sendExamEnd("Exam duration elapsed");
            networkClient.sendLogout("Exam timeout auto-logout");
            networkClient.close();
        }
        timerService.stop();
        JOptionPane.showMessageDialog(this, "Exam time is over! Decrypted paper wiped and session logged out.");
        resetToLogin();
    }

    private void handleTamperTermination(String reason) {
        examActive = false;
        packageReady = false;
        keyReleasedByServer = false;
        CryptoService.wipe(serverReleasedKey);
        serverReleasedKey = null;
        timerService.stop();
        tamperGuard.wipeTrackedPackage();
        if (viewerFrame != null) {
            viewerFrame.closeAndWipe();
            viewerFrame = null;
        }
        if (networkClient != null && networkClient.isConnected()) {
            networkClient.close();
        }
        setVisible(true);
        JOptionPane.showMessageDialog(this, "SECURITY LOCKOUT / DESTROYED:\n" + reason, "Tamper Alert", JOptionPane.ERROR_MESSAGE);
        resetToLogin();
    }

    private void logoutAndReset(String reason) {
        examActive = false;
        CryptoService.wipe(serverReleasedKey);
        serverReleasedKey = null;
        timerService.stop();
        tamperGuard.wipeTrackedPackage();
        if (viewerFrame != null) {
            viewerFrame.closeAndWipe();
            viewerFrame = null;
        }
        if (networkClient != null && networkClient.isConnected()) {
            networkClient.sendLogout(reason);
            networkClient.close();
        }
        resetToLogin();
    }

    private void resetToLogin() {
        precheckService.stopLoop();
        packageReady = false;
        keyReleasedByServer = false;
        wrongKeyAttempts = 0;
        pnlKeyEntry.setVisible(false);
        txtPin.setText("");
        txtExamKey.setText("");
        setVisible(true);
        cardLayout.show(rootCards, CARD_LOGIN);
    }

    private void shutdownKiosk() {
        precheckService.stopLoop();
        timerService.stop();
        tamperGuard.wipeTrackedPackage();
        if (networkClient != null) networkClient.close();
        System.exit(0);
    }

    // ---- NetworkClient.Listener ----
    @Override
    public void onAuthSuccess(String studentName, String centerId, JsonObject examInfo) {
        this.currentStudentName = studentName;
        SwingUtilities.invokeLater(() -> {
            lblLobbyHeader.setText("Connected: " + currentStudentId + " — " + studentName + " (Center: " + centerId + ")");
            applyExamInfo(examInfo);
            cardLayout.show(rootCards, CARD_LOBBY);
        });
    }

    @Override
    public void onTimeSync(long serverTimeMs, JsonObject examInfo) {
        SwingUtilities.invokeLater(() -> applyExamInfo(examInfo));
    }

    private void applyExamInfo(JsonObject examInfo) {
        if (examInfo == null) return;
        currentExamId = examInfo.get("exam_id").getAsString();
        unlockTimestampMs = examInfo.get("unlock_timestamp_ms").getAsLong();
        durationMinutes = examInfo.get("duration_minutes").getAsInt();
        expectedFileSha256 = examInfo.get("file_sha256").getAsString();
        timerService.setSchedule(unlockTimestampMs, durationMinutes);
        timerService.startPreUnlockCountdown(
                sec -> SwingUtilities.invokeLater(() ->
                        lblUnlockCountdown.setText("UNLOCK IN: " + TimerService.formatHms(sec))),
                () -> {
                    if (packageReady && networkClient != null && networkClient.isConnected()) {
                        networkClient.sendKeyRequest();
                    }
                }
        );
    }

    @Override
    public void onPackageProgress(int receivedChunks, int totalChunks) {
        SwingUtilities.invokeLater(() ->
                lblPackageStatus.setText("Receiving encrypted package: chunk " + receivedChunks + " / " + totalChunks));
    }

    @Override
    public void onPackageReady(String examId, long unlockMs, int durMin, String fileSha256, String pkgSha256) {
        this.currentExamId = examId;
        this.unlockTimestampMs = unlockMs;
        this.durationMinutes = durMin;
        this.expectedFileSha256 = fileSha256;
        this.packageReady = true;

        timerService.setSchedule(unlockMs, durMin);
        tamperGuard.startMonitoring(issue -> {
            if (networkClient != null && networkClient.isConnected()) {
                networkClient.sendTamper(issue);
            }
            SwingUtilities.invokeLater(() -> handleTamperTermination(issue));
        });

        SwingUtilities.invokeLater(() -> {
            lblPackageStatus.setText("Encrypted Package Received & Integrity Verified (" + examId + ")");
            if (timerService.currentServerTimeMs() >= unlockMs && networkClient != null) {
                networkClient.sendKeyRequest();
            }
        });
    }

    @Override
    public void onKeyResponse(boolean allowed, String reason, String wrappedKeyB64, String fileSha256, String examId, int durMin, long unlockMs) {
        SwingUtilities.invokeLater(() -> {
            if (!allowed) {
                lblUnlockStatus.setText("Key request denied by Contract Engine: " + reason);
                return;
            }
            try {
                CryptoService.wipe(serverReleasedKey);
                serverReleasedKey = networkClient.unwrapSessionExamKey(wrappedKeyB64);
                expectedFileSha256 = fileSha256;
                keyReleasedByServer = true;
                lblUnlockStatus.setText("Server released key! Enter the Exam Key provided by Admin:");
                pnlKeyEntry.setVisible(true);
                txtExamKey.requestFocusInWindow();
                revalidate();
            } catch (Exception e) {
                lblUnlockStatus.setText("Failed to unwrap session key: " + e.getMessage());
            }
        });
    }

    @Override
    public void onDestroyCommand(String reason) {
        SwingUtilities.invokeLater(() -> handleTamperTermination(reason));
    }

    @Override
    public void onServerError(String code, String message) {
        SwingUtilities.invokeLater(() -> lblUnlockStatus.setText("Server [" + code + "]: " + message));
    }

    @Override
    public void onConnectionLost(String reason) {
        SwingUtilities.invokeLater(() -> handleTamperTermination(reason));
    }
}
