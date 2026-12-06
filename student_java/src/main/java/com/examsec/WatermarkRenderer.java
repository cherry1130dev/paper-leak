package com.examsec;

import java.awt.AlphaComposite;
import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.AffineTransform;
import java.awt.image.BufferedImage;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Draws a semi-transparent diagonal tiled watermark onto in-memory PDF page images.
 */
public final class WatermarkRenderer {
    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private WatermarkRenderer() {}

    public static String buildWatermarkText(String studentId, String studentName, String examId) {
        String ts = LocalDateTime.now().format(TS_FMT);
        return buildWatermarkText(studentId, studentName, examId, ts);
    }

    public static String buildWatermarkText(String studentId, String studentName, String examId, String timestamp) {
        return studentId + " | " + studentName + " | " + examId + " | " + timestamp;
    }

    /**
     * Returns a new BufferedImage copy with the tiled diagonal watermark drawn over sourcePage.
     */
    public static BufferedImage applyWatermark(
            BufferedImage sourcePage,
            String studentId,
            String studentName,
            String examId,
            String timestamp
    ) {
        int w = sourcePage.getWidth();
        int h = sourcePage.getHeight();
        BufferedImage copy = new BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g2 = copy.createGraphics();
        try {
            g2.drawImage(sourcePage, 0, 0, null);
            drawTiledWatermark(g2, w, h, buildWatermarkText(studentId, studentName, examId, timestamp));
        } finally {
            g2.dispose();
        }
        return copy;
    }

    public static void drawTiledWatermark(Graphics2D g2, int width, int height, String text) {
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g2.setComposite(AlphaComposite.getInstance(AlphaComposite.SRC_OVER, 0.22f));
        g2.setColor(new Color(180, 20, 20));

        int fontSize = Math.max(14, Math.min(24, width / 42));
        Font font = new Font("SansSerif", Font.BOLD, fontSize);
        g2.setFont(font);
        FontMetrics fm = g2.getFontMetrics();
        int textWidth = Math.max(120, fm.stringWidth(text));
        int stepX = textWidth + 90;
        int stepY = Math.max(110, fontSize * 6);

        AffineTransform origTransform = g2.getTransform();
        g2.rotate(Math.toRadians(-32), width / 2.0, height / 2.0);

        int diag = (int) Math.hypot(width, height);
        for (int y = -diag; y < diag * 2; y += stepY) {
            int offsetX = ((y / stepY) % 2 == 0) ? 0 : stepX / 2;
            for (int x = -diag + offsetX; x < diag * 2; x += stepX) {
                g2.drawString(text, x, y);
            }
        }
        g2.setTransform(origTransform);
    }
}
