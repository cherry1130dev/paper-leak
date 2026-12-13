package com.examsec;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.rendering.PDFRenderer;

import javax.swing.BorderFactory;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.WindowConstants;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.KeyEventDispatcher;
import java.awt.KeyboardFocusManager;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.KeyEvent;
import java.awt.image.BufferedImage;
import java.awt.Dimension;
import java.io.IOException;
import java.io.ByteArrayOutputStream;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Strict kiosk PDF viewer rendering decrypted PDF bytes strictly in memory with a live diagonal watermark.
 */
public class PdfViewerFrame extends JFrame {
    private static final DateTimeFormatter WATERMARK_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final String studentId;
    private final String studentName;
    private final String examId;
    private final Runnable onSessionFinished;
    private final Runnable onExitProcess;
    private final Runnable onSimulatePhoneDetected;
    private final boolean demoControls;

    private PDDocument document;
    private PDFRenderer renderer;
    private int currentPage = 0;
    private int totalPages = 0;
    private float currentDpi = 130f;

    private BufferedImage rawCurrentPage;
    private final JLabel pageImageLabel = new JLabel("", SwingConstants.CENTER);
    private JScrollPane pageScrollPane;
    private final JLabel pageInfoLabel = new JLabel("Page 1 / 1");
    private final JLabel timerLabel = new JLabel("REMAINING: --:--:--");
    private final Timer watermarkRefreshTimer;
    private KeyEventDispatcher kioskDispatcher;
    private volatile boolean closed = false;

    public PdfViewerFrame(
            byte[] decryptedPdfBytes,
            String studentId,
            String studentName,
            String examId,
            Runnable onSessionFinished
    ) throws IOException {
        this(decryptedPdfBytes, studentId, studentName, examId, onSessionFinished, null, false, null);
    }

    public PdfViewerFrame(
            byte[] decryptedPdfBytes,
            String studentId,
            String studentName,
            String examId,
            Runnable onSessionFinished,
            Runnable onExitProcess
    ) throws IOException {
        this(
                decryptedPdfBytes,
                studentId,
                studentName,
                examId,
                onSessionFinished,
                onExitProcess,
                false,
                null
        );
    }

    public PdfViewerFrame(
            byte[] decryptedPdfBytes,
            String studentId,
            String studentName,
            String examId,
            Runnable onSessionFinished,
            Runnable onExitProcess,
            boolean demoControls,
            Runnable onSimulatePhoneDetected
    ) throws IOException {
        this.studentId = studentId;
        this.studentName = studentName;
        this.examId = examId;
        this.onSessionFinished = onSessionFinished;
        this.onExitProcess = onExitProcess;
        this.demoControls = demoControls;
        this.onSimulatePhoneDetected = onSimulatePhoneDetected;

        try {
            this.document = repairPdfBytes(decryptedPdfBytes);
        } finally {
            CryptoService.wipe(decryptedPdfBytes);
        }

        this.renderer = new PDFRenderer(this.document);
        this.totalPages = this.document.getNumberOfPages();
        if (this.totalPages < 1) {
            throw new IOException("The decrypted PDF contains no pages.");
        }

        setTitle("Secure Exam Paper Viewer");
        setUndecorated(true);
        setAlwaysOnTop(true);
        setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        setExtendedState(JFrame.MAXIMIZED_BOTH);
        setBounds(getGraphicsConfiguration().getBounds());

        buildUi();
        installKioskGuards();
        renderCurrentPage();

        watermarkRefreshTimer = new Timer(1000, e -> refreshWatermarkOnly());
        watermarkRefreshTimer.start();
    }

    static PDDocument repairPdfBytes(byte[] pdfBytes) throws IOException {
        PDDocument loaded = Loader.loadPDF(pdfBytes);
        try {
            ByteArrayOutputStream repaired = new ByteArrayOutputStream();
            loaded.save(repaired);
            loaded.close();
            loaded = Loader.loadPDF(repaired.toByteArray());
            return loaded;
        } catch (IOException exc) {
            loaded.close();
            throw exc;
        }
    }

    private void buildUi() {
        setLayout(new BorderLayout());

        JPanel topBar = new JPanel(new BorderLayout(12, 0));
        topBar.setBackground(new Color(15, 41, 66));
        topBar.setBorder(BorderFactory.createEmptyBorder(10, 16, 10, 16));

        JLabel leftInfo = new JLabel("Exam: " + examId + "   |   Student: " + studentId + " (" + studentName + ")");
        leftInfo.setForeground(Color.WHITE);
        leftInfo.setFont(new Font("SansSerif", Font.BOLD, 14));
        topBar.add(leftInfo, BorderLayout.WEST);

        timerLabel.setForeground(new Color(134, 239, 172));
        timerLabel.setFont(new Font("Monospaced", Font.BOLD, 20));
        timerLabel.setHorizontalAlignment(SwingConstants.CENTER);
        topBar.add(timerLabel, BorderLayout.CENTER);

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        controls.setOpaque(false);

        JButton btnPrev = new JButton("< Prev");
        JButton btnNext = new JButton("Next >");
        JButton btnZoomOut = new JButton("Zoom -");
        JButton btnZoomIn = new JButton("Zoom +");
        JButton btnSimulatePhone = new JButton("Simulate Phone Detected");
        JButton btnFinish = new JButton("Submit & Logout");

        pageInfoLabel.setForeground(Color.WHITE);
        pageInfoLabel.setFont(new Font("SansSerif", Font.BOLD, 13));

        btnPrev.addActionListener(e -> {
            if (currentPage > 0) {
                currentPage--;
                renderCurrentPage();
            }
        });
        btnNext.addActionListener(e -> {
            if (currentPage < totalPages - 1) {
                currentPage++;
                renderCurrentPage();
            }
        });
        btnZoomOut.addActionListener(e -> {
            currentDpi = Math.max(75f, currentDpi - 20f);
            renderCurrentPage();
        });
        btnZoomIn.addActionListener(e -> {
            currentDpi = Math.min(240f, currentDpi + 20f);
            renderCurrentPage();
        });
        btnFinish.setBackground(new Color(185, 28, 28));
        btnFinish.setForeground(Color.WHITE);
        btnFinish.setFont(new Font("SansSerif", Font.BOLD, 12));
        btnFinish.addActionListener(e -> {
            int ans = JOptionPane.showConfirmDialog(
                    this,
                    "End exam and wipe decrypted paper from memory?",
                    "Finish & Logout",
                    JOptionPane.YES_NO_OPTION
            );
            if (ans == JOptionPane.YES_OPTION) {
                closeAndWipe();
                onSessionFinished.run();
            }
        });
        btnSimulatePhone.setVisible(demoControls);
        btnSimulatePhone.setBackground(new Color(185, 28, 28));
        btnSimulatePhone.setForeground(Color.WHITE);
        btnSimulatePhone.addActionListener(e -> {
            if (onSimulatePhoneDetected != null) {
                onSimulatePhoneDetected.run();
            }
        });

        controls.add(btnPrev);
        controls.add(pageInfoLabel);
        controls.add(btnNext);
        controls.add(btnZoomOut);
        controls.add(btnZoomIn);
        controls.add(btnSimulatePhone);
        controls.add(btnFinish);
        topBar.add(controls, BorderLayout.EAST);

        add(topBar, BorderLayout.NORTH);

        pageImageLabel.setBackground(new Color(30, 41, 59));
        pageImageLabel.setOpaque(true);
        pageImageLabel.setHorizontalAlignment(SwingConstants.CENTER);
        pageImageLabel.setVerticalAlignment(SwingConstants.CENTER);
        pageImageLabel.setOpaque(true);
        pageImageLabel.setBackground(new Color(30, 41, 59));
        pageScrollPane = new JScrollPane(pageImageLabel);
        pageScrollPane.getVerticalScrollBar().setUnitIncrement(24);
        pageScrollPane.setTransferHandler(null);
        add(pageScrollPane, BorderLayout.CENTER);
    }

    private void installKioskGuards() {
        clearClipboard();
        kioskDispatcher = e -> {
            if (!isActive()) return false;
            if (e.getID() == KeyEvent.KEY_PRESSED) {
                clearClipboard();
                int code = e.getKeyCode();
                if ((e.isControlDown() && e.isShiftDown() && code == KeyEvent.VK_Q)
                        || (e.isControlDown() && e.isAltDown() && code == KeyEvent.VK_DELETE)) {
                    e.consume();
                    SwingUtilities.invokeLater(() -> {
                        closeAndWipe();
                        if (onExitProcess != null) {
                            onExitProcess.run();
                        } else {
                            onSessionFinished.run();
                        }
                    });
                    return true;
                }
                if ((e.isAltDown() && (code == KeyEvent.VK_F4 || code == KeyEvent.VK_TAB))
                        || code == KeyEvent.VK_PRINTSCREEN
                        || (e.isControlDown() && (code == KeyEvent.VK_P || code == KeyEvent.VK_C
                        || code == KeyEvent.VK_X || code == KeyEvent.VK_V || code == KeyEvent.VK_S))) {
                    e.consume();
                    return true;
                }
            }
            return false;
        };
        KeyboardFocusManager.getCurrentKeyboardFocusManager().addKeyEventDispatcher(kioskDispatcher);
    }

    private void clearClipboard() {
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(""), null);
        } catch (Exception ignored) {
        }
    }

    public void updateRemainingSeconds(long secondsLeft) {
        SwingUtilities.invokeLater(() -> {
            timerLabel.setText("REMAINING: " + TimerService.formatHms(secondsLeft));
            if (secondsLeft <= 300) {
                timerLabel.setForeground(new Color(252, 165, 165));
            }
        });
    }

    private void renderCurrentPage() {
        if (closed || renderer == null) return;
        try {
            rawCurrentPage = renderer.renderImageWithDPI(currentPage, currentDpi);
            if (rawCurrentPage == null) {
                throw new IOException("PDFBox returned no image for page " + (currentPage + 1) + ".");
            }
            pageInfoLabel.setText("Page " + (currentPage + 1) + " / " + Math.max(1, totalPages));
            refreshWatermarkOnly();
        } catch (IOException e) {
            JOptionPane.showMessageDialog(this, "PDF render error: " + e.getMessage());
        }
    }

    private void refreshWatermarkOnly() {
        if (closed || rawCurrentPage == null) return;
        String ts = LocalDateTime.now().format(WATERMARK_FMT);
        BufferedImage watermarked = WatermarkRenderer.applyWatermark(rawCurrentPage, studentId, studentName, examId, ts);
        pageImageLabel.setText("");
        pageImageLabel.setIcon(new ImageIcon(watermarked));
        pageImageLabel.setPreferredSize(new Dimension(watermarked.getWidth(), watermarked.getHeight()));
        pageImageLabel.setMinimumSize(new Dimension(watermarked.getWidth(), watermarked.getHeight()));
        pageImageLabel.revalidate();
        pageImageLabel.repaint();
        if (pageScrollPane != null) {
            pageScrollPane.revalidate();
            pageScrollPane.repaint();
        }
    }

    public void closeAndWipe() {
        if (closed) return;
        closed = true;
        watermarkRefreshTimer.stop();
        if (kioskDispatcher != null) {
            KeyboardFocusManager.getCurrentKeyboardFocusManager().removeKeyEventDispatcher(kioskDispatcher);
            kioskDispatcher = null;
        }
        clearClipboard();
        if (rawCurrentPage != null) {
            rawCurrentPage.flush();
            rawCurrentPage = null;
        }
        pageImageLabel.setIcon(null);
        renderer = null;
        if (document != null) {
            try {
                document.close();
            } catch (IOException ignored) {
            }
            document = null;
        }
        dispose();
    }
}
