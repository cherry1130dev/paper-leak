package com.examsec;

import org.junit.jupiter.api.Test;

import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;

import static org.junit.jupiter.api.Assertions.*;

public class WatermarkRendererTest {

    @Test
    void testWatermarkDrawsSemiTransparentTiledOverlayInMemory() {
        BufferedImage blank = new BufferedImage(800, 1000, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = blank.createGraphics();
        g.setColor(Color.WHITE);
        g.fillRect(0, 0, 800, 1000);
        g.dispose();

        BufferedImage watermarked = WatermarkRenderer.applyWatermark(
                blank, "STU001", "Alice", "CS101", "2026-12-02 18:45:00"
        );

        assertEquals(800, watermarked.getWidth());
        assertEquals(1000, watermarked.getHeight());

        int changedPixels = 0;
        int whiteRgb = Color.WHITE.getRGB();
        for (int y = 0; y < 1000; y += 2) {
            for (int x = 0; x < 800; x += 2) {
                if (watermarked.getRGB(x, y) != whiteRgb) {
                    changedPixels++;
                }
            }
        }
        assertTrue(changedPixels > 500, "Expected watermark pixels across page, found " + changedPixels);
    }

    @Test
    void testWatermarkTextIncludesRequiredMetadata() {
        String text = WatermarkRenderer.buildWatermarkText("STU99", "Bob", "EXAM-1", "2026-12-02 10:00:00");
        assertTrue(text.contains("STU99"));
        assertTrue(text.contains("Bob"));
        assertTrue(text.contains("EXAM-1"));
        assertTrue(text.contains("2026-12-02 10:00:00"));
    }
}
