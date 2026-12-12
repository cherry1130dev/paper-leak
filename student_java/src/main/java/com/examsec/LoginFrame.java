package com.examsec;

import com.google.gson.JsonObject;

import javax.crypto.AEADBadTagException;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.ImageIcon;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.WindowConstants;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.KeyEventDispatcher;
import java.awt.KeyboardFocusManager;
import java.awt.Toolkit;
import java.awt.Image;
import java.awt.datatransfer.StringSelection;
import java.awt.event.KeyEvent;
import java.security.MessageDigest;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import javax.imageio.ImageIO;
import java.util.ArrayList;
import java.util.List;

/**
 * Kiosk-mode student launcher with:
 *  - Pre-login compact check card (verifying devices, offline/Wi-Fi, and Admin reachability)
 *  - Clean modern Student Login card
 *  - Lobby with countdown, staged/released encrypted key box (Unhide/Hide + Copy),
 *    and verification box (Paste + Unhide/Hide + Decrypt & Open)
 *  - No exit button or exit shortcut shown in the student window
 */
public class LoginFrame extends JFrame implements NetworkClient.Listener {
    private static final String CARD_CHECKING = "CHECKING";
    private static final String CARD_CHECK_REPORT = "CHECK_REPORT";
    private static final String CARD_LOGIN = "LOGIN";
    private static final String CARD_LOBBY = "LOBBY";

    private static final Color NAVY = new Color(15, 41, 66);
    private static final Color BG_LIGHT = new Color(241, 245, 249);
    private static final Color GREEN = new Color(21, 128, 61);
    private static final Color AMBER = new Color(180, 83, 9);
    private static final Color RED = new Color(185, 28, 28);

    private final AppConfig config;
    private final PrecheckService precheckService;
    private final TamperGuard tamperGuard;
    private final TimerService timerService;
    private final boolean crashLeftoverOnStartup;

    private final CardLayout cardLayout = new CardLayout();
    private final JPanel rootCards = new JPanel(cardLayout);

    // Compact Pre-login check report components
    private final JPanel pnlReportHeader = new JPanel(new BorderLayout());
    private final JLabel lblReportHeader = new JLabel("CONNECTION CHECK", SwingConstants.CENTER);
    private final JTextArea txtCheckReport = new JTextArea(11, 56);
    private final JTextField txtAdminIp = new JTextField(15);
    private final JTextField txtAdminPort = new JTextField(6);
    private final JButton btnProceedAnyway = new JButton("Proceed to Login");
    private final JLabel lblReportHint = new JLabel("Checking every 2 seconds...", SwingConstants.CENTER);

    // Login screen components
    private final JTextField txtStudentId = new JTextField(20);
    private final JPasswordField txtPin = new JPasswordField(20);
    private final JButton btnTogglePin = new JButton("Show");
    private final JLabel lblCrashWarning = new JLabel("");
    private final JLabel lblLoginEnvBadge = new JLabel("ALL CONNECTIONS OK");
    private final JLabel lblLoginStatus = new JLabel(" ");
    private final JButton btnLoginSubmit = new JButton("Login & Connect");

    // Lobby / countdown / key Copy+Paste+Hide/Unhide components
    private final JLabel lblLobbyHeader = new JLabel("Authenticated");
    private final JLabel lblPackageStatus = new JLabel("Waiting for Admin to send encrypted paper...");
    private final JLabel lblUnlockCountdown = new JLabel("UNLOCK IN: --:--:--", SwingConstants.CENTER);
    private final JLabel lblUnlockStatus = new JLabel("Key will appear below once sent/unlocked by Admin.");
    private final JButton btnRequestKey = new JButton("Request Key from Server");

    private final JPasswordField txtReceivedKey = new JPasswordField(32);
    private final JButton btnToggleReceivedKey = new JButton("Unhide");
    private final JButton btnCopyReceivedKey = new JButton("Copy Key");

    private final JPasswordField txtExamKeyInput = new JPasswordField(32);
    private final JButton btnToggleInputKey = new JButton("Unhide");
    private final JButton btnPasteKey = new JButton("Paste");
    private final JButton btnUnlockPaper = new JButton("Decrypt & Open Paper");

    private NetworkClient networkClient;
    private CameraHubClient cameraHubClient;
    private PdfViewerFrame viewerFrame;

    private volatile String targetAdminHost;
    private volatile int targetAdminPort;
    private volatile boolean forceEditAdminTarget = false;
    private volatile boolean proceededWithWarnings = false;
    private volatile boolean authenticating = false;
    private volatile List<String> latestEnvIssues = List.of();

    private volatile String currentStudentId = "";
    private volatile String currentNodeId = "";
    private volatile String currentStudentName = "";
    private volatile String currentExamId = "";
    private volatile String expectedFileSha256 = "";
    private volatile long unlockTimestampMs = 0L;
    private volatile int durationMinutes = 60;
    private volatile boolean packageReady = false;
    private volatile boolean keyReleasedByServer = false;
    private volatile boolean examActive = false;
    private volatile int wrongKeyAttempts = 0;
    private volatile boolean phoneTerminationTriggered = false;
    private byte[] lastCameraFrame;

    private byte[] serverReleasedKey;
    private String releasedKeyDisplayValue = "";
    private String copiedKeyBuffer = "";
    private final JLabel lblCameraPreview = new JLabel("Camera preview", SwingConstants.CENTER);
    private final JLabel lblLoginCameraPreview = new JLabel("Camera preview", SwingConstants.CENTER);
    private final JButton btnSimulatePhone = new JButton("Simulate Phone Detected");

    public LoginFrame(AppConfig config, TamperGuard tamperGuard, boolean crashLeftoverOnStartup) {
        this(config, tamperGuard, crashLeftoverOnStartup, new AppConfig.CliOptions("", "", "", -1, -1, ""));
    }

    public LoginFrame(
            AppConfig config,
            TamperGuard tamperGuard,
            boolean crashLeftoverOnStartup,
            AppConfig.CliOptions options
    ) {
        this.config = config;
        this.tamperGuard = tamperGuard;
        this.crashLeftoverOnStartup = crashLeftoverOnStartup;
        this.targetAdminHost = config.defaultAdminIp;
        this.targetAdminPort = config.serverPort;
        this.timerService = new TimerService();
        this.precheckService = new PrecheckService(config);

        boolean kiosk = config.kioskFullscreen || "NETWORK".equalsIgnoreCase(config.mode);
        setTitle(options.windowTitle().isBlank() ? "ExamSec Student Kiosk" : options.windowTitle());
        setUndecorated(kiosk);
        setAlwaysOnTop(kiosk);
        setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        if (kiosk) {
            setExtendedState(JFrame.MAXIMIZED_BOTH);
            setBounds(getGraphicsConfiguration().getBounds());
        } else {
            setSize(960, 720);
            if (options.x() >= 0 && options.y() >= 0) {
                setLocation(options.x(), options.y());
            } else {
                setLocationRelativeTo(null);
            }
        }

        buildCards();
        setContentPane(rootCards);
        installKioskKeyGuards();
        if ("LOCAL_DEMO".equalsIgnoreCase(config.mode)) {
            cameraHubClient = new CameraHubClient(this::onCameraFrame);
            cameraHubClient.start();
        }
        txtStudentId.setText(options.studentId());
        currentNodeId = options.nodeId();
        if ("LOCAL_DEMO".equalsIgnoreCase(config.mode) && !options.pin().isBlank()) {
            txtPin.setText(options.pin());
        }

        if (crashLeftoverOnStartup) {
            lblCrashWarning.setText("Notice: Prior unclean shutdown detected — leftover file wiped.");
        }

        cardLayout.show(rootCards, CARD_CHECKING);
        startContinuousMonitor();
    }

    private void buildCards() {
        rootCards.add(buildCheckingCard(), CARD_CHECKING);
        rootCards.add(buildCheckReportCard(), CARD_CHECK_REPORT);
        rootCards.add(buildLoginCard(), CARD_LOGIN);
        rootCards.add(buildLobbyCard(), CARD_LOBBY);
    }

    private JPanel buildCheckingCard() {
        JPanel bg = new JPanel(new GridBagLayout());
        bg.setBackground(BG_LIGHT);

        JPanel card = new JPanel();
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setBackground(Color.WHITE);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(203, 213, 225), 1),
                BorderFactory.createEmptyBorder(28, 38, 28, 38)
        ));

        JLabel title = new JLabel("Checking Connections & Security...");
        title.setFont(new Font("SansSerif", Font.BOLD, 20));
        title.setForeground(NAVY);
        title.setAlignmentX(Component.CENTER_ALIGNMENT);
        card.add(title);
        card.add(Box.createVerticalStrut(10));

        String checkText = "LOCAL_DEMO".equalsIgnoreCase(config.mode)
                ? "Verifying CameraHub and local Admin server (" + targetAdminHost + ":" + targetAdminPort + ")"
                : "Verifying camera, keyboard, Wi-Fi, and Admin server (" + targetAdminHost + ":" + targetAdminPort + ")";
        JLabel sub = new JLabel(checkText);
        sub.setFont(new Font("SansSerif", Font.PLAIN, 13));
        sub.setForeground(new Color(100, 116, 139));
        sub.setAlignmentX(Component.CENTER_ALIGNMENT);
        card.add(sub);

        bg.add(card);
        return bg;
    }

    private JPanel buildCheckReportCard() {
        // Compact centered card instead of a sprawling full-screen box
        JPanel bg = new JPanel(new GridBagLayout());
        bg.setBackground(BG_LIGHT);

        JPanel card = new JPanel(new BorderLayout(12, 12));
        card.setBackground(Color.WHITE);
        card.setPreferredSize(new Dimension(690, 440));
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(203, 213, 225), 2),
                BorderFactory.createEmptyBorder(0, 0, 14, 0)
        ));

        pnlReportHeader.setBackground(NAVY);
        pnlReportHeader.setBorder(BorderFactory.createEmptyBorder(12, 16, 12, 16));
        lblReportHeader.setForeground(Color.WHITE);
        lblReportHeader.setFont(new Font("SansSerif", Font.BOLD, 16));
        pnlReportHeader.add(lblReportHeader, BorderLayout.CENTER);
        card.add(pnlReportHeader, BorderLayout.NORTH);

        JPanel body = new JPanel(new BorderLayout(10, 10));
        body.setBackground(Color.WHITE);
        body.setBorder(BorderFactory.createEmptyBorder(10, 18, 4, 18));

        txtCheckReport.setEditable(false);
        txtCheckReport.setBackground(new Color(248, 250, 252));
        txtCheckReport.setForeground(new Color(30, 41, 59));
        txtCheckReport.setFont(new Font("Monospaced", Font.PLAIN, 12));
        txtCheckReport.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));
        JScrollPane scroll = new JScrollPane(txtCheckReport);
        scroll.setBorder(BorderFactory.createLineBorder(new Color(226, 232, 240)));
        body.add(scroll, BorderLayout.CENTER);

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.CENTER, 8, 4));
        controls.setBackground(Color.WHITE);

        txtAdminIp.setText(targetAdminHost);
        txtAdminPort.setText(String.valueOf(targetAdminPort));
        boolean localDemo = "LOCAL_DEMO".equalsIgnoreCase(config.mode);
        txtAdminIp.setEditable(!localDemo);
        txtAdminPort.setEditable(!localDemo);

        controls.add(new JLabel("Admin IP:"));
        controls.add(txtAdminIp);
        controls.add(new JLabel("Port:"));
        controls.add(txtAdminPort);

        JButton btnApply = new JButton("Re-check");
        btnApply.addActionListener(e -> applyAdminTargetAndRecheck());
        controls.add(btnApply);

        btnProceedAnyway.setFont(new Font("SansSerif", Font.BOLD, 12));
        btnProceedAnyway.setBackground(GREEN);
        btnProceedAnyway.setForeground(Color.WHITE);
        btnProceedAnyway.addActionListener(e -> {
            proceededWithWarnings = true;
            forceEditAdminTarget = false;
            cardLayout.show(rootCards, CARD_LOGIN);
        });
        controls.add(btnProceedAnyway);
        body.add(controls, BorderLayout.SOUTH);

        card.add(body, BorderLayout.CENTER);

        lblReportHint.setFont(new Font("SansSerif", Font.PLAIN, 12));
        lblReportHint.setForeground(new Color(100, 116, 139));
        card.add(lblReportHint, BorderLayout.SOUTH);

        bg.add(card);
        return bg;
    }

    private JPanel buildLoginCard() {
        JPanel bg = new JPanel(new GridBagLayout());
        bg.setBackground(BG_LIGHT);

        JPanel card = new JPanel(new BorderLayout());
        card.setBackground(Color.WHITE);
        card.setPreferredSize(new Dimension(500, 520));
        card.setBorder(BorderFactory.createLineBorder(new Color(203, 213, 225), 2));

        JPanel header = new JPanel(new BorderLayout());
        header.setBackground(NAVY);
        header.setBorder(BorderFactory.createEmptyBorder(14, 20, 14, 20));
        JLabel title = new JLabel("Student Exam Login", SwingConstants.CENTER);
        title.setForeground(Color.WHITE);
        title.setFont(new Font("SansSerif", Font.BOLD, 20));
        header.add(title, BorderLayout.CENTER);
        card.add(header, BorderLayout.NORTH);

        JPanel body = new JPanel();
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
        body.setBackground(Color.WHITE);
        body.setBorder(BorderFactory.createEmptyBorder(18, 28, 22, 28));

        lblLoginEnvBadge.setForeground(GREEN);
        lblLoginEnvBadge.setFont(new Font("SansSerif", Font.BOLD, 12));
        lblLoginEnvBadge.setAlignmentX(Component.CENTER_ALIGNMENT);
        body.add(lblLoginEnvBadge);
        body.add(Box.createVerticalStrut(6));

        lblCrashWarning.setForeground(RED);
        lblCrashWarning.setFont(new Font("SansSerif", Font.BOLD, 11));
        lblCrashWarning.setAlignmentX(Component.CENTER_ALIGNMENT);
        body.add(lblCrashWarning);
        body.add(Box.createVerticalStrut(10));

        lblLoginCameraPreview.setPreferredSize(new Dimension(320, 180));
        lblLoginCameraPreview.setMinimumSize(new Dimension(320, 180));
        lblLoginCameraPreview.setAlignmentX(Component.CENTER_ALIGNMENT);
        lblLoginCameraPreview.setVisible(config.showPreview);
        body.add(lblLoginCameraPreview);
        body.add(Box.createVerticalStrut(10));

        JPanel form = new JPanel(new GridBagLayout());
        form.setOpaque(false);
        GridBagConstraints gc = new GridBagConstraints();
        gc.insets = new Insets(6, 6, 6, 6);
        gc.anchor = GridBagConstraints.WEST;

        gc.gridx = 0; gc.gridy = 0;
        form.add(new JLabel("Student ID:"), gc);
        gc.gridx = 1; gc.gridwidth = 2;
        txtStudentId.setTransferHandler(null);
        form.add(txtStudentId, gc);

        gc.gridx = 0; gc.gridy = 1; gc.gridwidth = 1;
        form.add(new JLabel("6-Digit PIN:"), gc);
        gc.gridx = 1;
        txtPin.setColumns(14);
        txtPin.setEchoChar('*');
        txtPin.setTransferHandler(null);
        form.add(txtPin, gc);

        gc.gridx = 2;
        btnTogglePin.addActionListener(e -> {
            boolean hidden = txtPin.getEchoChar() != 0;
            txtPin.setEchoChar(hidden ? (char) 0 : '*');
            btnTogglePin.setText(hidden ? "Hide" : "Show");
        });
        form.add(btnTogglePin, gc);

        body.add(form);
        body.add(Box.createVerticalStrut(8));

        lblLoginStatus.setAlignmentX(Component.CENTER_ALIGNMENT);
        lblLoginStatus.setForeground(new Color(100, 116, 139));
        body.add(lblLoginStatus);
        body.add(Box.createVerticalStrut(14));

        JPanel btns = new JPanel(new FlowLayout(FlowLayout.CENTER, 10, 0));
        btns.setOpaque(false);
        btnLoginSubmit.setFont(new Font("SansSerif", Font.BOLD, 13));
        btnLoginSubmit.setBackground(new Color(15, 76, 129));
        btnLoginSubmit.setForeground(Color.WHITE);
        btnLoginSubmit.addActionListener(e -> connectAndLoginToAdmin());

        JButton btnViewChecks = new JButton("Connection Checks");
        btnViewChecks.addActionListener(e -> {
            forceEditAdminTarget = true;
            cardLayout.show(rootCards, CARD_CHECK_REPORT);
        });

        btns.add(btnLoginSubmit);
        btns.add(btnViewChecks);
        body.add(btns);

        card.add(body, BorderLayout.CENTER);
        bg.add(card);
        return bg;
    }

    private JPanel buildLobbyCard() {
        JPanel panel = new JPanel(new BorderLayout(16, 16));
        panel.setBackground(BG_LIGHT);

        JPanel top = new JPanel(new BorderLayout());
        top.setBackground(NAVY);
        top.setBorder(BorderFactory.createEmptyBorder(12, 24, 12, 24));

        lblLobbyHeader.setFont(new Font("SansSerif", Font.BOLD, 17));
        lblLobbyHeader.setForeground(Color.WHITE);
        top.add(lblLobbyHeader, BorderLayout.WEST);

        JPanel east = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        east.setOpaque(false);
        lblCameraPreview.setPreferredSize(new Dimension(320, 180));
        lblCameraPreview.setVisible(config.showPreview);
        east.add(lblCameraPreview);
        btnSimulatePhone.setVisible(config.demoControls);
        btnSimulatePhone.addActionListener(e -> handlePhoneTermination(
                1.0,
                lastCameraFrame != null ? lastCameraFrame : "simulated-phone".getBytes(StandardCharsets.UTF_8)
        ));
        east.add(btnSimulatePhone);
        JButton btnLogout = new JButton("Logout");
        btnLogout.addActionListener(e -> logoutAndReset("Student logged out from lobby"));
        east.add(btnLogout);
        top.add(east, BorderLayout.EAST);
        panel.add(top, BorderLayout.NORTH);

        JPanel bodyWrap = new JPanel(new GridBagLayout());
        bodyWrap.setBackground(BG_LIGHT);

        JPanel mainCard = new JPanel();
        mainCard.setLayout(new BoxLayout(mainCard, BoxLayout.Y_AXIS));
        mainCard.setBackground(Color.WHITE);
        mainCard.setPreferredSize(new Dimension(860, 440));
        mainCard.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(203, 213, 225), 2),
                BorderFactory.createEmptyBorder(26, 32, 26, 32)
        ));

        lblUnlockCountdown.setFont(new Font("Monospaced", Font.BOLD, 40));
        lblUnlockCountdown.setForeground(new Color(15, 76, 129));
        lblUnlockCountdown.setAlignmentX(Component.CENTER_ALIGNMENT);
        mainCard.add(lblUnlockCountdown);
        mainCard.add(Box.createVerticalStrut(10));

        lblPackageStatus.setFont(new Font("SansSerif", Font.BOLD, 15));
        lblPackageStatus.setForeground(new Color(30, 41, 59));
        lblPackageStatus.setAlignmentX(Component.CENTER_ALIGNMENT);
        mainCard.add(lblPackageStatus);
        mainCard.add(Box.createVerticalStrut(8));

        lblUnlockStatus.setFont(new Font("SansSerif", Font.PLAIN, 13));
        lblUnlockStatus.setForeground(new Color(100, 116, 139));
        lblUnlockStatus.setAlignmentX(Component.CENTER_ALIGNMENT);
        mainCard.add(lblUnlockStatus);
        mainCard.add(Box.createVerticalStrut(14));

        btnRequestKey.setAlignmentX(Component.CENTER_ALIGNMENT);
        btnRequestKey.setBackground(new Color(15, 76, 129));
        btnRequestKey.setForeground(Color.WHITE);
        btnRequestKey.setFont(new Font("SansSerif", Font.BOLD, 13));
        btnRequestKey.addActionListener(e -> {
            if (networkClient != null && networkClient.isConnected()) {
                networkClient.sendKeyRequest();
            }
        });
        mainCard.add(btnRequestKey);
        mainCard.add(Box.createVerticalStrut(18));

        // Key Receive + Copy/Paste + Hide/Unhide Box
        JPanel keyPanel = new JPanel(new GridBagLayout());
        keyPanel.setBackground(new Color(248, 250, 252));
        keyPanel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createTitledBorder("Exam Decryption Key (Copy & Paste)"),
                BorderFactory.createEmptyBorder(10, 14, 12, 14)
        ));
        GridBagConstraints gc = new GridBagConstraints();
        gc.insets = new Insets(6, 6, 6, 6);
        gc.anchor = GridBagConstraints.WEST;

        // Row 0: Received key from Admin (masked + Unhide/Hide + Copy)
        gc.gridx = 0; gc.gridy = 0;
        keyPanel.add(new JLabel("Received Key:"), gc);

        gc.gridx = 1;
        txtReceivedKey.setEditable(false);
        txtReceivedKey.setEchoChar('*');
        txtReceivedKey.setFont(new Font("Monospaced", Font.BOLD, 13));
        txtReceivedKey.setTransferHandler(null);
        keyPanel.add(txtReceivedKey, gc);

        gc.gridx = 2;
        btnToggleReceivedKey.setEnabled(false);
        btnToggleReceivedKey.addActionListener(e -> {
            boolean hidden = txtReceivedKey.getEchoChar() != 0;
            txtReceivedKey.setEchoChar(hidden ? (char) 0 : '*');
            btnToggleReceivedKey.setText(hidden ? "Hide" : "Unhide");
        });
        keyPanel.add(btnToggleReceivedKey, gc);

        gc.gridx = 3;
        btnCopyReceivedKey.setEnabled(false);
        btnCopyReceivedKey.addActionListener(e -> copyReceivedKeyToAppBuffer());
        keyPanel.add(btnCopyReceivedKey, gc);

        // Row 1: Paste / Enter key box (masked + Unhide/Hide + Paste + Decrypt & Open)
        gc.gridx = 0; gc.gridy = 1;
        keyPanel.add(new JLabel("Paste Key Here:"), gc);

        gc.gridx = 1;
        txtExamKeyInput.setEchoChar('*');
        txtExamKeyInput.setFont(new Font("Monospaced", Font.BOLD, 13));
        txtExamKeyInput.setTransferHandler(null);
        keyPanel.add(txtExamKeyInput, gc);

        gc.gridx = 2;
        btnToggleInputKey.addActionListener(e -> {
            boolean hidden = txtExamKeyInput.getEchoChar() != 0;
            txtExamKeyInput.setEchoChar(hidden ? (char) 0 : '*');
            btnToggleInputKey.setText(hidden ? "Hide" : "Unhide");
        });
        keyPanel.add(btnToggleInputKey, gc);

        gc.gridx = 3;
        btnPasteKey.setEnabled(false);
        btnPasteKey.addActionListener(e -> pasteKeyFromAppBuffer());
        keyPanel.add(btnPasteKey, gc);

        gc.gridx = 4;
        btnUnlockPaper.setBackground(GREEN);
        btnUnlockPaper.setForeground(Color.WHITE);
        btnUnlockPaper.setFont(new Font("SansSerif", Font.BOLD, 13));
        btnUnlockPaper.addActionListener(e -> attemptDecryptAndOpen());
        keyPanel.add(btnUnlockPaper, gc);

        mainCard.add(keyPanel);
        bodyWrap.add(mainCard);
        panel.add(bodyWrap, BorderLayout.CENTER);
        return panel;
    }

    private void copyReceivedKeyToAppBuffer() {
        if (releasedKeyDisplayValue == null || releasedKeyDisplayValue.isEmpty()) {
            JOptionPane.showMessageDialog(this, "No unlocked key received yet.");
            return;
        }
        copiedKeyBuffer = releasedKeyDisplayValue;
        btnPasteKey.setEnabled(true);
        lblUnlockStatus.setText("Key copied securely. Click 'Paste' in the verification box and open the paper.");
    }

    private void pasteKeyFromAppBuffer() {
        if (copiedKeyBuffer == null || copiedKeyBuffer.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Click 'Copy Key' first after the key is received.");
            return;
        }
        txtExamKeyInput.setText(copiedKeyBuffer);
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
                if ((e.isControlDown() && e.isShiftDown() && code == KeyEvent.VK_Q)
                        || (e.isControlDown() && e.isAltDown() && code == KeyEvent.VK_DELETE)) {
                    e.consume();
                    SwingUtilities.invokeLater(this::shutdownKiosk);
                    return true;
                }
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

    private void startContinuousMonitor() {
        precheckService.startMonitorLoop(
                () -> targetAdminHost,
                () -> targetAdminPort,
                () -> networkClient == null || !networkClient.isConnected(),
                this::onMonitorTick
        );
    }

    private void applyAdminTargetAndRecheck() {
        String host = txtAdminIp.getText().trim();
        int port;
        try {
            port = Integer.parseInt(txtAdminPort.getText().trim());
            if (host.isEmpty() || port <= 0 || port > 65535) {
                throw new NumberFormatException();
            }
        } catch (NumberFormatException e) {
            JOptionPane.showMessageDialog(this, "Enter a valid Admin IP and TCP port (1-65535).");
            return;
        }
        targetAdminHost = host;
        targetAdminPort = port;
        forceEditAdminTarget = false;
        lblReportHint.setText("Checking " + host + ":" + port + "...");
        startContinuousMonitor();
    }

    private void onMonitorTick(PrecheckService.CheckResult envResult, PrecheckService.CheckItem adminCheck) {
        SwingUtilities.invokeLater(() -> {
            latestEnvIssues = envResult.issues();

            // Once authenticated, keep checking/reporting advisory warnings; only stop if Admin disconnects
            if (networkClient != null && networkClient.isConnected()) {
                networkClient.sendPrecheckStatus(true, List.of(), envResult.issues());
                return;
            }

            boolean adminReachable = adminCheck != null && adminCheck.passed();

            if (!adminReachable) {
                proceededWithWarnings = false;
                pnlReportHeader.setBackground(RED);
                lblReportHeader.setText("ADMIN UNREACHABLE — CHECK CONNECTIONS");
                txtCheckReport.setText(formatCheckReport(envResult.items(), adminCheck));
                btnProceedAnyway.setEnabled(false);
                btnProceedAnyway.setText("Waiting for Admin...");
                lblReportHint.setText("Connect to Admin Wi-Fi hotspot or update IP above.");
                cardLayout.show(rootCards, CARD_CHECK_REPORT);
                return;
            }

            if (!forceEditAdminTarget && (envResult.passed() || proceededWithWarnings)) {
                if (envResult.passed()) {
                    lblLoginEnvBadge.setText("ALL CONNECTIONS OK (" + targetAdminHost + ":" + targetAdminPort + ")");
                    lblLoginEnvBadge.setForeground(GREEN);
                } else {
                    lblLoginEnvBadge.setText("ADMIN CONNECTED (" + targetAdminHost + ":" + targetAdminPort + ") — "
                            + envResult.issues().size() + " WARNING(S)");
                    lblLoginEnvBadge.setForeground(AMBER);
                }
                if (!authenticating) {
                    cardLayout.show(rootCards, CARD_LOGIN);
                }
                return;
            }

            pnlReportHeader.setBackground(envResult.passed() ? GREEN : AMBER);
            lblReportHeader.setText(envResult.passed() ? "ALL CHECKS PASSED" : "SYSTEM CHECK WARNINGS");
            txtCheckReport.setText(formatCheckReport(envResult.items(), adminCheck));
            btnProceedAnyway.setEnabled(true);
            btnProceedAnyway.setText("Proceed to Login");
            lblReportHint.setText("Admin " + targetAdminHost + ":" + targetAdminPort + " reachable. Click Proceed to Login.");
            cardLayout.show(rootCards, CARD_CHECK_REPORT);
        });
    }

    static String formatCheckReport(List<PrecheckService.CheckItem> envItems, PrecheckService.CheckItem adminItem) {
        List<PrecheckService.CheckItem> all = new ArrayList<>(envItems);
        if (adminItem != null) {
            all.add(adminItem);
        }
        StringBuilder failed = new StringBuilder();
        StringBuilder passed = new StringBuilder();
        int failCount = 0;
        for (PrecheckService.CheckItem item : all) {
            if (!item.passed()) {
                failCount++;
                failed.append(" [FAILED] ").append(item.checkName())
                        .append(" -> ").append(item.detail()).append("\n");
            } else {
                passed.append(" [OK]     ").append(item.checkName())
                        .append(" -> ").append(item.detail()).append("\n");
            }
        }
        StringBuilder sb = new StringBuilder();
        if (failCount > 0) {
            sb.append("ISSUES FOUND (").append(failCount).append("):\n");
            sb.append(failed).append("\n");
        }
        sb.append("PASSED:\n").append(passed);
        return sb.toString();
    }

    private void connectAndLoginToAdmin() {
        String sid = txtStudentId.getText().trim();
        char[] pinChars = txtPin.getPassword();
        if (sid.isEmpty() || pinChars.length != 6) {
            CryptoService.wipe(pinChars);
            JOptionPane.showMessageDialog(this, "Enter a valid Student ID and 6-digit PIN.");
            return;
        }
        String pin = new String(pinChars);
        CryptoService.wipe(pinChars);
        currentStudentId = sid;

        authenticating = true;
        btnLoginSubmit.setEnabled(false);
        lblLoginStatus.setText("Authenticating with " + targetAdminHost + ":" + targetAdminPort + "...");

        new Thread(() -> {
            try {
                networkClient = new NetworkClient(config, timerService, tamperGuard, this);
                networkClient.connectAndAuthenticate(
                        targetAdminHost,
                        targetAdminPort,
                        sid,
                        currentNodeId,
                        pin,
                        crashLeftoverOnStartup
                );
                networkClient.sendPrecheckStatus(true, List.of(), latestEnvIssues);
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> {
                    authenticating = false;
                    btnLoginSubmit.setEnabled(true);
                    lblLoginStatus.setText("Failed: " + ex.getMessage());
                    JOptionPane.showMessageDialog(this, "Connection/Login failed:\n" + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
                });
            }
        }, "ConnectThread").start();
    }

    private void attemptDecryptAndOpen() {
        if (!packageReady) {
            JOptionPane.showMessageDialog(this, "Waiting for Admin to send the encrypted exam paper.");
            return;
        }
        if (!keyReleasedByServer || serverReleasedKey == null) {
            JOptionPane.showMessageDialog(this, "Exam key is locked until unlock time.");
            return;
        }
        char[] enteredChars = txtExamKeyInput.getPassword();
        String entered = new String(enteredChars).trim();
        CryptoService.wipe(enteredChars);
        byte[] enteredKey = null;
        try {
            enteredKey = CryptoService.decodeGroupedBase32(entered);
            if (!MessageDigest.isEqual(enteredKey, serverReleasedKey)) {
                throw new AEADBadTagException("Entered key does not match released exam key.");
            }
            byte[] pkgBytes = tamperGuard.readVerifiedPackageBytes();
            byte[] decryptedPdf = CryptoService.decryptAesGcm(pkgBytes, enteredKey);
            CryptoService.wipe(pkgBytes);

            if (decryptedPdf.length < 5
                    || decryptedPdf[0] != '%' || decryptedPdf[1] != 'P'
                    || decryptedPdf[2] != 'D' || decryptedPdf[3] != 'F'
                    || decryptedPdf[4] != '-') {
                CryptoService.wipe(decryptedPdf);
                throw new IOException("Decrypted paper is not a valid PDF.");
            }

            String actualFileSha = CryptoService.sha256Hex(decryptedPdf);
            if (!expectedFileSha256.isEmpty() && !actualFileSha.equals(expectedFileSha256)) {
                CryptoService.wipe(decryptedPdf);
                networkClient.sendTamper("Decrypted paper SHA-256 mismatch against admin chain record");
                handleTamperTermination("Decrypted SHA-256 verification failed!");
                return;
            }

            CryptoService.wipe(enteredKey);
            CryptoService.wipe(serverReleasedKey);
            serverReleasedKey = null;
            releasedKeyDisplayValue = "";
            copiedKeyBuffer = "";
            txtReceivedKey.setText("");
            txtExamKeyInput.setText("");

            examActive = true;
            networkClient.sendPaperOpened();

            viewerFrame = new PdfViewerFrame(
                    decryptedPdf,
                    currentStudentId,
                    currentStudentName,
                    currentExamId,
                    this::completeExamAndReset,
                    this::shutdownKiosk,
                    config.demoControls,
                    this::simulatePhoneDetected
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
        releasedKeyDisplayValue = "";
        copiedKeyBuffer = "";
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
        JOptionPane.showMessageDialog(this, "SESSION STOPPED:\n" + reason, "Connection / Security Alert", JOptionPane.ERROR_MESSAGE);
        resetToLogin();
    }

    private void onCameraFrame(
            byte[] jpeg,
            int persons,
            int phones,
            double confidence,
            boolean phoneDetected,
            List<String> warnings
    ) {
        lastCameraFrame = jpeg;
        if (networkClient != null) {
            networkClient.updateProctorCounts(persons, phones);
            networkClient.updateProctorWarnings(warnings);
        }
        SwingUtilities.invokeLater(() -> {
            try {
                var image = ImageIO.read(new ByteArrayInputStream(jpeg));
                if (image != null) {
                    Image scaled = image.getScaledInstance(320, 180, Image.SCALE_SMOOTH);
                    for (JLabel preview : List.of(lblCameraPreview, lblLoginCameraPreview)) {
                        preview.setIcon(new ImageIcon(scaled));
                        preview.setText("");
                        preview.revalidate();
                        preview.repaint();
                    }
                }
            } catch (Exception ignored) {
            }
        });
        if (phoneDetected && examActive && !phoneTerminationTriggered) {
            SwingUtilities.invokeLater(() -> {
                if (shouldTriggerPhoneViolation(
                        phoneDetected,
                        examActive,
                        isExamWindowActive(),
                        phoneTerminationTriggered
                )) {
                    handlePhoneTermination(confidence, jpeg);
                }
            });
        }
    }

    static boolean shouldTriggerPhoneViolation(
            boolean phoneDetected,
            boolean examActive,
            boolean windowActive,
            boolean terminationTriggered
    ) {
        return phoneDetected && examActive && windowActive && !terminationTriggered;
    }

    private boolean isExamWindowActive() {
        return isExamWindowActive(isActive(), viewerFrame != null && viewerFrame.isActive());
    }

    static boolean isExamWindowActive(boolean loginActive, boolean viewerActive) {
        return loginActive || viewerActive;
    }

    private void simulatePhoneDetected() {
        byte[] evidence = lastCameraFrame != null
                ? lastCameraFrame
                : "simulated-phone".getBytes(StandardCharsets.UTF_8);
        handlePhoneTermination(1.0, evidence);
    }

    private void handlePhoneTermination(double confidence, byte[] evidenceFrame) {
        if (phoneTerminationTriggered) return;
        phoneTerminationTriggered = true;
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
        String evidenceSha = CryptoService.sha256Hex(evidenceFrame);
        if (networkClient != null && networkClient.isConnected()) {
            networkClient.sendViolation(confidence, evidenceSha, evidenceFrame);
            networkClient.sendExamEnd("AUTO_SUBMITTED_PHONE_DETECTED");
            networkClient.sendLogout("Phone violation auto-logout");
            networkClient.close();
        }
        JPanel red = new JPanel(new GridBagLayout());
        red.setBackground(RED);
        JLabel message = new JLabel(
                "<html><div style='text-align:center'>Exam terminated: mobile phone detected.<br>"
                        + "Your exam has been submitted and the admin has been notified.</div></html>",
                SwingConstants.CENTER
        );
        message.setForeground(Color.WHITE);
        message.setFont(new Font("SansSerif", Font.BOLD, 24));
        red.add(message);
        setContentPane(red);
        revalidate();
        repaint();
        Timer closeTimer = new Timer(5000, e -> {
            dispose();
            System.exit(0);
        });
        closeTimer.setRepeats(false);
        closeTimer.start();
    }

    private void logoutAndReset(String reason) {
        examActive = false;
        CryptoService.wipe(serverReleasedKey);
        serverReleasedKey = null;
        releasedKeyDisplayValue = "";
        copiedKeyBuffer = "";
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

    private void completeExamAndReset() {
        examActive = false;
        CryptoService.wipe(serverReleasedKey);
        serverReleasedKey = null;
        releasedKeyDisplayValue = "";
        copiedKeyBuffer = "";
        timerService.stop();
        tamperGuard.wipeTrackedPackage();
        if (viewerFrame != null) {
            viewerFrame.closeAndWipe();
            viewerFrame = null;
        }
        if (networkClient != null && networkClient.isConnected()) {
            networkClient.sendExamEnd("EXAM_COMPLETED");
            networkClient.sendLogout("Student completed exam");
            networkClient.close();
        }
        resetToLogin();
    }

    private void resetToLogin() {
        authenticating = false;
        proceededWithWarnings = false;
        forceEditAdminTarget = false;
        btnLoginSubmit.setEnabled(true);
        lblLoginStatus.setText(" ");
        packageReady = false;
        keyReleasedByServer = false;
        wrongKeyAttempts = 0;
        releasedKeyDisplayValue = "";
        copiedKeyBuffer = "";
        txtReceivedKey.setText("");
        txtReceivedKey.setEchoChar('*');
        btnToggleReceivedKey.setText("Unhide");
        btnToggleReceivedKey.setEnabled(false);
        btnCopyReceivedKey.setEnabled(false);
        txtExamKeyInput.setText("");
        txtExamKeyInput.setEchoChar('*');
        btnToggleInputKey.setText("Unhide");
        btnPasteKey.setEnabled(false);
        txtPin.setText("");
        setVisible(true);
        cardLayout.show(rootCards, CARD_CHECKING);
        startContinuousMonitor();
    }

    private void shutdownKiosk() {
        examActive = false;
        CryptoService.wipe(serverReleasedKey);
        serverReleasedKey = null;
        releasedKeyDisplayValue = "";
        copiedKeyBuffer = "";
        precheckService.stopLoop();
        timerService.stop();
        tamperGuard.wipeTrackedPackage();
        if (viewerFrame != null) {
            viewerFrame.closeAndWipe();
            viewerFrame = null;
        }
        if (networkClient != null) {
            if (networkClient.isConnected()) {
                networkClient.sendLogout("Stopped via hidden exit shortcut");
            }
            networkClient.close();
        }
        dispose();
        System.exit(0);
    }

    // ---- NetworkClient.Listener ----
    @Override
    public void onAuthSuccess(String studentName, String centerId, JsonObject examInfo) {
        this.currentStudentName = studentName;
        SwingUtilities.invokeLater(() -> {
            authenticating = false;
            btnLoginSubmit.setEnabled(true);
            lblLobbyHeader.setText("Student: " + currentStudentId + " — " + studentName + " (Center: " + centerId + ")");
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
                    if (networkClient != null && networkClient.isConnected()) {
                        networkClient.sendKeyRequest();
                    }
                }
        );
    }

    @Override
    public void onPackageProgress(int receivedChunks, int totalChunks) {
        SwingUtilities.invokeLater(() ->
                lblPackageStatus.setText("Receiving encrypted paper: chunk " + receivedChunks + " / " + totalChunks));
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
            lblPackageStatus.setText("Encrypted Paper Ready (" + examId + ")");
            if (timerService.currentServerTimeMs() >= unlockMs && networkClient != null) {
                networkClient.sendKeyRequest();
            }
        });
    }

    @Override
    public void onKeyStaged(String lockedPreview, String reason, long unlockMs) {
        SwingUtilities.invokeLater(() -> {
            txtReceivedKey.setText("LOCKED-" + lockedPreview);
            btnToggleReceivedKey.setEnabled(true);
            btnCopyReceivedKey.setEnabled(false);
            btnPasteKey.setEnabled(false);
            lblUnlockStatus.setText(reason);
        });
    }

    @Override
    public void onKeyResponse(boolean allowed, String reason, String wrappedKeyB64, String fileSha256, String examId, int durMin, long unlockMs) {
        SwingUtilities.invokeLater(() -> {
            if (!allowed) {
                lblUnlockStatus.setText("Key locked/denied: " + reason);
                return;
            }
            try {
                CryptoService.wipe(serverReleasedKey);
                serverReleasedKey = networkClient.unwrapSessionExamKey(wrappedKeyB64);
                expectedFileSha256 = fileSha256;
                keyReleasedByServer = true;

                releasedKeyDisplayValue = CryptoService.encodeGroupedBase32(serverReleasedKey);
                txtReceivedKey.setText(releasedKeyDisplayValue);
                txtReceivedKey.setEchoChar('*');
                btnToggleReceivedKey.setText("Unhide");
                btnToggleReceivedKey.setEnabled(true);
                btnCopyReceivedKey.setEnabled(true);

                lblUnlockStatus.setText("Encrypted key unlocked! Click 'Copy Key' then 'Paste' into the box below.");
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
