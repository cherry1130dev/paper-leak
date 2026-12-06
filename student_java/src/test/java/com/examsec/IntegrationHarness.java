package com.examsec;

import com.google.gson.JsonObject;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Headless Java integration harness invoked by Python pytest to verify live TCP
 * interoperability between AdminTCPServer (Python) and NetworkClient/CryptoService/TamperGuard/PDFBox (Java).
 *
 * Args: <host> <port> <studentId> <pin> <examKeyBase32> <privateDir>
 */
public class IntegrationHarness {
    public static void main(String[] args) throws Exception {
        if (args.length < 6) {
            System.err.println("Usage: IntegrationHarness <host> <port> <studentId> <pin> <examKeyB32> <privateDir>");
            System.exit(2);
        }
        String host = args[0];
        int port = Integer.parseInt(args[1]);
        String studentId = args[2];
        String pin = args[3];
        String expectedKeyB32 = args[4];
        Path privateDir = Path.of(args[5]);

        AppConfig cfg = new AppConfig();
        TimerService timer = new TimerService();
        TamperGuard guard = new TamperGuard(privateDir);
        guard.cleanupStartupLeftovers();

        CountDownLatch authLatch = new CountDownLatch(1);
        CountDownLatch pkgLatch = new CountDownLatch(1);
        CountDownLatch earlyDeniedLatch = new CountDownLatch(1);
        CountDownLatch keyReleasedLatch = new CountDownLatch(1);
        CountDownLatch destroyLatch = new CountDownLatch(1);

        AtomicReference<String> fileShaRef = new AtomicReference<>("");
        AtomicReference<String> wrappedKeyRef = new AtomicReference<>("");
        AtomicReference<String> failureRef = new AtomicReference<>();

        NetworkClient[] holder = new NetworkClient[1];
        NetworkClient client = new NetworkClient(cfg, timer, guard, new NetworkClient.Listener() {
            @Override
            public void onAuthSuccess(String studentName, String centerId, JsonObject examInfo) {
                authLatch.countDown();
            }

            @Override
            public void onTimeSync(long serverTimeMs, JsonObject examInfo) {}

            @Override
            public void onPackageProgress(int receivedChunks, int totalChunks) {}

            @Override
            public void onPackageReady(String examId, long unlockMs, int durMin, String fileSha256, String pkgSha256) {
                fileShaRef.set(fileSha256);
                pkgLatch.countDown();
            }

            @Override
            public void onKeyResponse(boolean allowed, String reason, String wrappedKeyB64, String fileSha256, String examId, int durMin, long unlockMs) {
                if (!allowed) {
                    earlyDeniedLatch.countDown();
                } else {
                    wrappedKeyRef.set(wrappedKeyB64);
                    fileShaRef.set(fileSha256);
                    keyReleasedLatch.countDown();
                }
            }

            @Override
            public void onDestroyCommand(String reason) {
                destroyLatch.countDown();
            }

            @Override
            public void onServerError(String code, String message) {
                failureRef.compareAndSet(null, code + ": " + message);
            }

            @Override
            public void onConnectionLost(String reason) {}
        });
        holder[0] = client;

        client.connectAndAuthenticate(host, port, studentId, pin, false);
        if (!authLatch.await(5, TimeUnit.SECONDS)) throw new AssertionError("Auth timed out");
        client.sendPrecheckStatus(true, List.of());

        if (!pkgLatch.await(10, TimeUnit.SECONDS)) throw new AssertionError("Package delivery timed out");

        // 1. Send early key request (must be denied by ContractEngine)
        client.sendKeyRequest();
        if (!earlyDeniedLatch.await(5, TimeUnit.SECONDS)) throw new AssertionError("Early key denial not received");

        // 2. Poll until unlock time passes and server releases key
        for (int i = 0; i < 30; i++) {
            if (keyReleasedLatch.getCount() == 0) break;
            Thread.sleep(300);
            client.sendKeyRequest();
        }
        if (!keyReleasedLatch.await(5, TimeUnit.SECONDS)) {
            throw new AssertionError("Key release timed out; error=" + failureRef.get());
        }

        // 3. Unwrap key, verify Base32 equality, decrypt AES-256-GCM package, verify SHA-256, load PDF via PDFBox
        byte[] unwrapped = client.unwrapSessionExamKey(wrappedKeyRef.get());
        String actualB32 = CryptoService.encodeGroupedBase32(unwrapped);
        if (!actualB32.equals(expectedKeyB32)) {
            throw new AssertionError("Unwrapped key mismatch");
        }
        byte[] pkgBytes = guard.readVerifiedPackageBytes();
        byte[] decryptedPdf = CryptoService.decryptAesGcm(pkgBytes, CryptoService.decodeGroupedBase32(expectedKeyB32));
        if (!CryptoService.sha256Hex(decryptedPdf).equals(fileShaRef.get())) {
            throw new AssertionError("Decrypted PDF SHA-256 mismatch");
        }
        try (PDDocument doc = Loader.loadPDF(decryptedPdf)) {
            if (doc.getNumberOfPages() < 1) throw new AssertionError("PDF has 0 pages");
        }
        client.sendPaperOpened();

        // 4. Wait for server DESTROY command and verify disk wipe
        if (!destroyLatch.await(5, TimeUnit.SECONDS)) throw new AssertionError("DESTROY command not received");
        try (var stream = Files.list(privateDir)) {
            if (stream.findAny().isPresent()) {
                throw new AssertionError("Encrypted package still present in privateDir after DESTROY");
            }
        }

        client.close();
        System.out.println("JAVA_INTEGRATION_OK");
    }
}
