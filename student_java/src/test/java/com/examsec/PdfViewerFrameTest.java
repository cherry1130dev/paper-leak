package com.examsec;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

public class PdfViewerFrameTest {
    @Test
    void repairPdfBytesProducesReloadableDocument() throws Exception {
        byte[] raw = (
                "%PDF-1.4\n"
                        + "1 0 obj <</Type /Catalog /Pages 2 0 R>> endobj\n"
                        + "2 0 obj <</Type /Pages /Kids [3 0 R] /Count 1>> endobj\n"
                        + "3 0 obj <</Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]"
                        + " /Contents 4 0 R>> endobj\n"
                        + "4 0 obj <</Length 44>> stream\n"
                        + "BT /F1 12 Tf 50 750 Td (Question Paper) Tj ET\n"
                        + "endstream endobj\n"
                        + "xref\n0 5\n0000000000 65535 f \n"
                        + "0000000009 00000 n \n"
                        + "0000000058 00000 n \n"
                        + "0000000115 00000 n \n"
                        + "0000000195 00000 n \n"
                        + "trailer <</Size 5 /Root 1 0 R>>\n"
                        + "startxref\n999\n%%EOF\n"
        ).getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);

        try (PDDocument repaired = PdfViewerFrame.repairPdfBytes(raw)) {
            assertTrue(repaired.getNumberOfPages() == 1);
        }
    }
}
