package com.examsec;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class LoginFrameFocusTest {
    @Test
    void onlyFocusedExamWindowHandlesSharedPhoneDetection() {
        assertTrue(LoginFrame.shouldTriggerPhoneViolation(true, true, true, false));
        assertFalse(LoginFrame.shouldTriggerPhoneViolation(true, true, false, false));
        assertFalse(LoginFrame.shouldTriggerPhoneViolation(true, true, true, true));
    }

    @Test
    void pdfViewerActiveCountsAsExamWindowActive() {
        assertFalse(LoginFrame.isExamWindowActive(false, false));
        assertTrue(LoginFrame.isExamWindowActive(false, true));
        assertTrue(LoginFrame.isExamWindowActive(true, false));
    }
}
