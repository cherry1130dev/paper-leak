package com.examsec;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Synchronized exam timer anchored to Admin server clock offset.
 */
public class TimerService {
    private volatile long clockOffsetMs = 0L;
    private volatile long unlockTimestampMs = 0L;
    private volatile long endTimestampMs = 0L;
    private volatile boolean unlockTriggered = false;
    private volatile boolean timeoutTriggered = false;
    private ScheduledExecutorService exec;

    public void syncServerTime(long serverTimeMs) {
        this.clockOffsetMs = serverTimeMs - System.currentTimeMillis();
    }

    public long currentServerTimeMs() {
        return System.currentTimeMillis() + clockOffsetMs;
    }

    public void setSchedule(long unlockTimestampMs, int durationMinutes) {
        this.unlockTimestampMs = unlockTimestampMs;
        this.endTimestampMs = unlockTimestampMs + (durationMinutes * 60_000L);
        this.unlockTriggered = false;
        this.timeoutTriggered = false;
    }

    public void startPreUnlockCountdown(Consumer<Long> onSecondsLeft, Runnable onUnlockReached) {
        stop();
        exec = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "PreUnlockTimer");
            t.setDaemon(true);
            return t;
        });
        exec.scheduleAtFixedRate(() -> {
            if (unlockTimestampMs <= 0) return;
            long remMs = unlockTimestampMs - currentServerTimeMs();
            long remSec = Math.max(0L, (remMs + 999L) / 1000L);
            onSecondsLeft.accept(remSec);
            if (remMs <= 0 && !unlockTriggered) {
                unlockTriggered = true;
                onUnlockReached.run();
            }
        }, 0, 1, TimeUnit.SECONDS);
    }

    public void startExamTimer(Consumer<Long> onSecondsLeft, Runnable onExamTimeout) {
        stop();
        exec = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "ExamCountdownTimer");
            t.setDaemon(true);
            return t;
        });
        exec.scheduleAtFixedRate(() -> {
            if (endTimestampMs <= 0) return;
            long remMs = endTimestampMs - currentServerTimeMs();
            long remSec = Math.max(0L, (remMs + 999L) / 1000L);
            onSecondsLeft.accept(remSec);
            if (remMs <= 0 && !timeoutTriggered) {
                timeoutTriggered = true;
                stop();
                onExamTimeout.run();
            }
        }, 0, 1, TimeUnit.SECONDS);
    }

    public void stop() {
        if (exec != null) {
            exec.shutdownNow();
            exec = null;
        }
    }

    public static String formatHms(long totalSeconds) {
        long h = totalSeconds / 3600;
        long m = (totalSeconds % 3600) / 60;
        long s = totalSeconds % 60;
        return String.format("%02d:%02d:%02d", h, m, s);
    }
}
