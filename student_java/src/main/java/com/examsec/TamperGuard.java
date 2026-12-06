package com.examsec;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Protects the encrypted paper blob inside app-private storage:
 *  - Detects leftover packages from prior abnormal crash/kill on startup
 *  - Continuously monitors size, SHA-256 checksum, and unexpected file copies
 *  - Securely overwrites with random bytes before deletion
 */
public class TamperGuard {
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Path privateDir;
    private volatile Path trackedFile;
    private volatile long expectedSize = -1;
    private volatile String expectedSha256 = "";
    private ScheduledExecutorService monitorExec;

    public TamperGuard(Path privateDir) {
        this.privateDir = privateDir;
    }

    /**
     * Checks on startup whether any leftover package files remain from a crash/force-kill.
     * Securely overwrites and deletes all files found, returning true if any existed.
     */
    public boolean cleanupStartupLeftovers() {
        boolean found = false;
        try {
            Files.createDirectories(privateDir);
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(privateDir)) {
                for (Path p : stream) {
                    if (Files.isRegularFile(p)) {
                        found = true;
                        secureDelete(p);
                    }
                }
            }
        } catch (IOException ignored) {
        }
        return found;
    }

    public synchronized Path storeEncryptedPackage(String examId, byte[] packageBytes, String expectedPackageSha256)
            throws IOException {
        Files.createDirectories(privateDir);
        wipeTrackedPackage();

        String safeName = examId.replaceAll("[^A-Za-z0-9_-]", "_") + ".enc";
        Path target = privateDir.resolve(safeName);
        Files.write(target, packageBytes);

        this.trackedFile = target;
        this.expectedSize = packageBytes.length;
        this.expectedSha256 = expectedPackageSha256;
        return target;
    }

    public synchronized byte[] readVerifiedPackageBytes() throws IOException {
        Path file = trackedFile;
        if (file == null || !Files.isRegularFile(file)) {
            throw new IOException("Encrypted package file is missing.");
        }
        byte[] data = Files.readAllBytes(file);
        if (data.length != expectedSize) {
            throw new IOException("Encrypted package size mismatch.");
        }
        if (!CryptoService.sha256Hex(data).equals(expectedSha256)) {
            throw new IOException("Encrypted package SHA-256 checksum mismatch.");
        }
        return data;
    }

    public void startMonitoring(Consumer<String> onTamper) {
        stopMonitoring();
        monitorExec = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "TamperGuardMonitor");
            t.setDaemon(true);
            return t;
        });
        monitorExec.scheduleWithFixedDelay(() -> {
            String issue = checkIntegrity();
            if (issue != null) {
                wipeTrackedPackage();
                stopMonitoring();
                onTamper.accept(issue);
            }
        }, 1000, 1000, TimeUnit.MILLISECONDS);
    }

    public void stopMonitoring() {
        if (monitorExec != null) {
            monitorExec.shutdownNow();
            monitorExec = null;
        }
    }

    public synchronized String checkIntegrity() {
        Path file = trackedFile;
        if (file == null) {
            return null;
        }
        try {
            if (!Files.isRegularFile(file)) {
                return "Encrypted package file was deleted externally.";
            }
            long actualSize = Files.size(file);
            if (actualSize != expectedSize) {
                return "Encrypted package size modified (expected " + expectedSize + ", got " + actualSize + ").";
            }
            byte[] data = Files.readAllBytes(file);
            String actualHash = CryptoService.sha256Hex(data);
            if (!actualHash.equals(expectedSha256)) {
                return "Encrypted package checksum modified (tamper detected).";
            }
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(privateDir)) {
                for (Path p : stream) {
                    if (Files.isRegularFile(p) && !p.equals(file)) {
                        return "Unauthorized duplicate/extra file found in app-private storage: " + p.getFileName();
                    }
                }
            }
            return null;
        } catch (IOException e) {
            return "Unable to verify encrypted package integrity: " + e.getMessage();
        }
    }

    public synchronized void wipeTrackedPackage() {
        stopMonitoring();
        if (trackedFile != null) {
            secureDelete(trackedFile);
            trackedFile = null;
        }
        expectedSize = -1;
        expectedSha256 = "";
        cleanupStartupLeftovers();
    }

    public static void secureDelete(Path path) {
        if (path == null || !Files.exists(path)) {
            return;
        }
        try {
            long size = Files.size(path);
            if (size > 0) {
                byte[] buf = new byte[(int) Math.min(65536, size)];
                try (RandomAccessFile raf = new RandomAccessFile(path.toFile(), "rw")) {
                    long remaining = size;
                    while (remaining > 0) {
                        RANDOM.nextBytes(buf);
                        int toWrite = (int) Math.min(buf.length, remaining);
                        raf.write(buf, 0, toWrite);
                        remaining -= toWrite;
                    }
                    raf.getFD().sync();
                }
                CryptoService.wipe(buf);
            }
        } catch (IOException ignored) {
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
        }
    }
}
