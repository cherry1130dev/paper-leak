package com.examsec;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Authenticated, HMAC-SHA256-protected TCP JSON-lines client for Admin <-> Student communication.
 */
public class NetworkClient {

    public interface Listener {
        void onAuthSuccess(String studentName, String centerId, JsonObject examInfo);
        void onTimeSync(long serverTimeMs, JsonObject examInfo);
        void onPackageProgress(int receivedChunks, int totalChunks);
        void onPackageReady(String examId, long unlockTimestampMs, int durationMinutes, String fileSha256, String packageSha256);
        void onKeyResponse(boolean allowed, String reason, String wrappedKeyB64, String fileSha256, String examId, int durationMinutes, long unlockTimestampMs);
        default void onKeyStaged(String lockedPreview, String reason, long unlockTimestampMs) {}
        void onDestroyCommand(String reason);
        void onServerError(String code, String message);
        void onConnectionLost(String reason);
    }

    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();

    private final AppConfig config;
    private final TimerService timerService;
    private final TamperGuard tamperGuard;
    private final Listener listener;

    private Socket socket;
    private BufferedReader reader;
    private PrintWriter writer;
    private final Object sendLock = new Object();

    private volatile boolean running = false;
    private volatile boolean intentionalClose = false;
    private volatile String studentId = "";
    private volatile String nodeId = "";
    private volatile int lastPersons;
    private volatile int lastPhones;
    private volatile java.util.List<String> lastWarnings = java.util.List.of();
    private volatile String currentExamId = "";
    private byte[] sessionKey;
    private final Set<String> seenServerNonces = Collections.synchronizedSet(new HashSet<>());

    // Chunk reassembly state
    private String pendingExamId = "";
    private int pendingPackageSize = 0;
    private int pendingTotalChunks = 0;
    private String pendingFileSha256 = "";
    private String pendingPackageSha256 = "";
    private long pendingUnlockMs = 0L;
    private int pendingDurationMin = 60;
    private byte[][] pendingChunks;
    private int receivedChunksCount = 0;

    public NetworkClient(AppConfig config, TimerService timerService, TamperGuard tamperGuard, Listener listener) {
        this.config = config;
        this.timerService = timerService;
        this.tamperGuard = tamperGuard;
        this.listener = listener;
    }

    public void connectAndAuthenticate(String host, int port, String studentId, String pin, boolean crashLeftover)
            throws IOException, GeneralSecurityException {
        connectAndAuthenticate(host, port, studentId, "", pin, crashLeftover);
    }

    public void connectAndAuthenticate(
            String host,
            int port,
            String studentId,
            String nodeId,
            String pin,
            boolean crashLeftover
    ) throws IOException, GeneralSecurityException {
        this.studentId = studentId;
        this.nodeId = nodeId;
        this.intentionalClose = false;
        this.seenServerNonces.clear();

        socket = new Socket();
        socket.connect(new InetSocketAddress(host, port), 5000);
        socket.setSoTimeout(10000);
        reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
        writer = new PrintWriter(new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true);

        // 1. HELLO (unsigned)
        JsonObject helloPayload = new JsonObject();
        if (!nodeId.isBlank()) helloPayload.addProperty("node_id", nodeId);
        sendEnvelope("HELLO", helloPayload, "", false);

        // 2. CHALLENGE
        JsonObject chMsg = readLineBlocking();
        String chType = chMsg.get("type").getAsString();
        if ("ERROR".equals(chType)) {
            JsonObject p = chMsg.getAsJsonObject("payload");
            throw new IOException(p.get("message").getAsString());
        }
        if (!"CHALLENGE".equals(chType)) {
            throw new IOException("Expected CHALLENGE, got " + chType);
        }

        JsonObject chPayload = chMsg.getAsJsonObject("payload");
        String challengeHex = chPayload.get("challenge").getAsString();
        int iterations = chPayload.get("kdf_iterations").getAsInt();
        long serverTimeMs = chPayload.get("server_time_ms").getAsLong();
        timerService.syncServerTime(serverTimeMs);

        if (chPayload.has("allow_internal_camera")) {
            config.allowInternalCamera = chPayload.get("allow_internal_camera").getAsBoolean();
        }
        if (chPayload.has("max_wrong_attempts")) {
            config.maxWrongAttempts = chPayload.get("max_wrong_attempts").getAsInt();
        }

        this.sessionKey = CryptoService.deriveSessionKey(pin, studentId, challengeHex, iterations);

        // 3. AUTH (signed with derived sessionKey)
        JsonObject authPayload = new JsonObject();
        authPayload.addProperty("challenge", challengeHex);
        authPayload.addProperty("crash_leftover", crashLeftover);
        if (!nodeId.isBlank()) authPayload.addProperty("node_id", nodeId);
        sendEnvelope("AUTH", authPayload, "", true);

        // 4. AUTH_OK or DESTROY/ERROR
        JsonObject authResp = readLineBlocking();
        String respType = authResp.get("type").getAsString();
        if ("ERROR".equals(respType)) {
            JsonObject p = authResp.getAsJsonObject("payload");
            throw new IOException(p.get("message").getAsString());
        }
        if (!CryptoService.verifyMessageHmac(sessionKey, authResp)) {
            throw new IOException("Server AUTH response failed HMAC verification.");
        }
        if ("DESTROY".equals(respType)) {
            String reason = authResp.getAsJsonObject("payload").get("reason").getAsString();
            tamperGuard.wipeTrackedPackage();
            throw new IOException("Account locked/destroyed by server: " + reason);
        }
        if (!"AUTH_OK".equals(respType)) {
            throw new IOException("Unexpected handshake response: " + respType);
        }

        JsonObject okPayload = authResp.getAsJsonObject("payload");
        timerService.syncServerTime(okPayload.get("server_time_ms").getAsLong());
        String name = okPayload.get("name").getAsString();
        String centerId = okPayload.get("center_id").getAsString();
        JsonObject examInfo = (okPayload.has("exam") && okPayload.get("exam").isJsonObject())
                ? okPayload.getAsJsonObject("exam")
                : null;
        if (examInfo != null && examInfo.has("exam_id")) {
            this.currentExamId = examInfo.get("exam_id").getAsString();
        }

        socket.setSoTimeout(15000);
        running = true;
        Thread readerThread = new Thread(this::readLoop, "StudentNetReader");
        readerThread.setDaemon(true);
        readerThread.start();

        Thread heartbeatThread = new Thread(this::heartbeatLoop, "StudentNetHeartbeat");
        heartbeatThread.setDaemon(true);
        heartbeatThread.start();

        listener.onAuthSuccess(name, centerId, examInfo);
    }

    private void heartbeatLoop() {
        while (running) {
            try {
                Thread.sleep(5000);
                if (running) {
                    sendTimeSync();
                    sendProctorHeartbeat(lastPersons, lastPhones);
                }
            } catch (InterruptedException e) {
                break;
            } catch (Exception e) {
                if (!intentionalClose && running) {
                    tamperGuard.wipeTrackedPackage();
                    running = false;
                    listener.onConnectionLost("Disconnected from Admin laptop: " + e.getMessage());
                }
                break;
            }
        }
    }

    private JsonObject readLineBlocking() throws IOException {
        String line = reader.readLine();
        if (line == null) {
            throw new IOException("Server closed connection.");
        }
        return JsonParser.parseString(line).getAsJsonObject();
    }

    private void readLoop() {
        try {
            String line;
            while (running) {
                line = reader.readLine();
                if (line == null) {
                    if (!intentionalClose && running) {
                        tamperGuard.wipeTrackedPackage();
                        running = false;
                        listener.onConnectionLost("Admin laptop closed the connection.");
                    }
                    break;
                }
                line = line.trim();
                if (line.isEmpty()) continue;
                JsonObject msg = JsonParser.parseString(line).getAsJsonObject();
                handleIncoming(msg);
            }
        } catch (IOException e) {
            if (!intentionalClose && running) {
                tamperGuard.wipeTrackedPackage();
                running = false;
                listener.onConnectionLost("Connection to Admin lost: " + e.getMessage());
            }
        } finally {
            running = false;
        }
    }

    private void handleIncoming(JsonObject msg) {
        String type = msg.has("type") ? msg.get("type").getAsString() : "";
        if ("ERROR".equals(type)) {
            JsonObject p = msg.getAsJsonObject("payload");
            listener.onServerError(
                    p.has("code") ? p.get("code").getAsString() : "ERROR",
                    p.has("message") ? p.get("message").getAsString() : "Server error"
            );
            return;
        }

        if (sessionKey == null || !CryptoService.verifyMessageHmac(sessionKey, msg)) {
            listener.onServerError("HMAC_INVALID", "Rejected unauthenticated server message: " + type);
            return;
        }

        String nonce = msg.get("nonce").getAsString();
        if (!seenServerNonces.add(nonce)) {
            listener.onServerError("REPLAY_DETECTED", "Rejected replayed server message nonce.");
            return;
        }

        long ts = msg.get("timestamp").getAsLong();
        long skewLimit = config.clockSkewSeconds * 1000L;
        if (!"TIME_SYNC".equals(type) && Math.abs(timerService.currentServerTimeMs() - ts) > skewLimit) {
            listener.onServerError("CLOCK_SKEW", "Rejected message with excessive clock skew.");
            return;
        }

        JsonObject payload = msg.has("payload") && msg.get("payload").isJsonObject()
                ? msg.getAsJsonObject("payload")
                : new JsonObject();

        switch (type) {
            case "TIME_SYNC" -> {
                long serverMs = payload.get("server_time_ms").getAsLong();
                timerService.syncServerTime(serverMs);
                JsonObject examInfo = (payload.has("exam") && payload.get("exam").isJsonObject())
                        ? payload.getAsJsonObject("exam")
                        : null;
                if (examInfo != null && examInfo.has("exam_id")) {
                    currentExamId = examInfo.get("exam_id").getAsString();
                }
                listener.onTimeSync(serverMs, examInfo);
            }
            case "PACKAGE_META" -> handlePackageMeta(payload);
            case "PACKAGE_DATA" -> handlePackageData(payload);
            case "KEY_RESPONSE" -> {
                boolean allowed = payload.get("allowed").getAsBoolean();
                boolean stagedLocked = payload.has("staged_locked") && payload.get("staged_locked").getAsBoolean();
                String reason = payload.has("reason") ? payload.get("reason").getAsString() : "";
                String wrapped = payload.has("wrapped_key") ? payload.get("wrapped_key").getAsString() : "";
                String lockedPreview = payload.has("locked_preview") ? payload.get("locked_preview").getAsString() : "";
                String fileSha = payload.has("file_sha256") ? payload.get("file_sha256").getAsString() : "";
                String examId = payload.has("exam_id") ? payload.get("exam_id").getAsString() : currentExamId;
                int dur = payload.has("duration_minutes") ? payload.get("duration_minutes").getAsInt() : 60;
                long unlockMs = payload.has("unlock_timestamp_ms") ? payload.get("unlock_timestamp_ms").getAsLong() : 0L;
                if (payload.has("server_time_ms")) {
                    timerService.syncServerTime(payload.get("server_time_ms").getAsLong());
                }
                if (!allowed && stagedLocked) {
                    listener.onKeyStaged(lockedPreview, reason, unlockMs);
                } else {
                    listener.onKeyResponse(allowed, reason, wrapped, fileSha, examId, dur, unlockMs);
                }
            }
            case "DESTROY" -> {
                String reason = payload.has("reason") ? payload.get("reason").getAsString() : "Paper revoked by Admin";
                tamperGuard.wipeTrackedPackage();
                listener.onDestroyCommand(reason);
            }
            default -> {
            }
        }
    }

    private void handlePackageMeta(JsonObject payload) {
        pendingExamId = payload.get("exam_id").getAsString();
        currentExamId = pendingExamId;
        pendingPackageSize = payload.get("package_size").getAsInt();
        pendingTotalChunks = payload.get("total_chunks").getAsInt();
        pendingFileSha256 = payload.get("file_sha256").getAsString();
        pendingPackageSha256 = payload.get("package_sha256").getAsString();
        pendingUnlockMs = payload.get("unlock_timestamp_ms").getAsLong();
        pendingDurationMin = payload.get("duration_minutes").getAsInt();
        pendingChunks = new byte[pendingTotalChunks][];
        receivedChunksCount = 0;
        listener.onPackageProgress(0, pendingTotalChunks);
    }

    private void handlePackageData(JsonObject payload) {
        if (pendingChunks == null) return;
        int idx = payload.get("chunk_index").getAsInt();
        if (idx < 0 || idx >= pendingTotalChunks) return;

        byte[] chunk = Base64.getDecoder().decode(payload.get("data_b64").getAsString());
        if (pendingChunks[idx] == null) {
            receivedChunksCount++;
        }
        pendingChunks[idx] = chunk;
        listener.onPackageProgress(receivedChunksCount, pendingTotalChunks);

        if (receivedChunksCount == pendingTotalChunks) {
            try {
                ByteArrayOutputStream out = new ByteArrayOutputStream(pendingPackageSize);
                for (byte[] part : pendingChunks) {
                    if (part == null) return;
                    out.write(part);
                }
                byte[] fullPkg = out.toByteArray();
                pendingChunks = null;

                if (fullPkg.length != pendingPackageSize || !CryptoService.sha256Hex(fullPkg).equals(pendingPackageSha256)) {
                    sendTamper("Received encrypted package checksum or size mismatch");
                    tamperGuard.wipeTrackedPackage();
                    listener.onDestroyCommand("Encrypted package transfer failed integrity check.");
                    return;
                }

                tamperGuard.storeEncryptedPackage(pendingExamId, fullPkg, pendingPackageSha256);
                CryptoService.wipe(fullPkg);
                listener.onPackageReady(pendingExamId, pendingUnlockMs, pendingDurationMin, pendingFileSha256, pendingPackageSha256);
            } catch (IOException e) {
                listener.onServerError("STORAGE_ERROR", "Failed to store encrypted package: " + e.getMessage());
            }
        }
    }

    public byte[] unwrapSessionExamKey(String wrappedB64) throws GeneralSecurityException {
        return CryptoService.unwrapKeyFromSession(wrappedB64, sessionKey);
    }

    public void sendPrecheckStatus(boolean passed, java.util.List<String> issues) {
        sendPrecheckStatus(passed, issues, java.util.List.of());
    }

    public void sendPrecheckStatus(boolean passed, java.util.List<String> issues, java.util.List<String> warnings) {
        if (!running) return;
        JsonObject p = new JsonObject();
        p.addProperty("passed", passed);
        com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
        for (String s : issues) arr.add(s);
        p.add("issues", arr);
        if (warnings != null && !warnings.isEmpty()) {
            com.google.gson.JsonArray wArr = new com.google.gson.JsonArray();
            for (String w : warnings) wArr.add(w);
            p.add("warnings", wArr);
        }
        sendEnvelope("PRECHECK_STATUS", p, currentExamId, true);
    }

    public void sendTimeSync() {
        if (!running) return;
        sendEnvelope("TIME_SYNC", new JsonObject(), currentExamId, true);
    }

    public void sendKeyRequest() {
        if (!running) return;
        sendEnvelope("KEY_REQUEST", new JsonObject(), currentExamId, true);
    }

    public void sendWrongKey(String reason) {
        if (!running) return;
        JsonObject p = new JsonObject();
        p.addProperty("reason", reason);
        sendEnvelope("WRONG_KEY", p, currentExamId, true);
    }

    public void sendPaperOpened() {
        if (!running) return;
        sendEnvelope("PAPER_OPENED", new JsonObject(), currentExamId, true);
    }

    public void sendTamper(String reason) {
        if (!running) return;
        JsonObject p = new JsonObject();
        p.addProperty("reason", reason);
        sendEnvelope("TAMPER", p, currentExamId, true);
    }

    public void sendExamEnd(String reason) {
        if (!running) return;
        JsonObject p = new JsonObject();
        p.addProperty("reason", reason);
        sendEnvelope("EXAM_END", p, currentExamId, true);
    }

    public void sendViolation(double confidence, String evidenceSha256, byte[] evidenceFrame) {
        if (!running) return;
        JsonObject p = new JsonObject();
        p.addProperty("type", "PHONE_DETECTED");
        p.addProperty("student_id", studentId);
        p.addProperty("node_id", nodeId);
        p.addProperty("exam_id", currentExamId);
        p.addProperty("ts", timerService.currentServerTimeMs());
        p.addProperty("confidence", confidence);
        p.addProperty("evidence_sha256", evidenceSha256);
        p.addProperty("evidence_b64", Base64.getEncoder().encodeToString(evidenceFrame));
        sendEnvelope("VIOLATION", p, currentExamId, true);
    }

    public void updateProctorCounts(int persons, int phones) {
        lastPersons = persons;
        lastPhones = phones;
    }

    public void updateProctorWarnings(java.util.List<String> warnings) {
        lastWarnings = warnings;
    }

    public void sendProctorHeartbeat(int persons, int phones) {
        if (!running) return;
        JsonObject p = new JsonObject();
        p.addProperty("student_id", studentId);
        p.addProperty("node_id", nodeId);
        p.addProperty("persons", persons);
        p.addProperty("phones", phones);
        p.addProperty("ts", timerService.currentServerTimeMs());
        com.google.gson.JsonArray warningArr = new com.google.gson.JsonArray();
        for (String warning : lastWarnings) warningArr.add(warning);
        p.add("warnings", warningArr);
        sendEnvelope("PROCTOR_HEARTBEAT", p, currentExamId, true);
    }

    public void sendLogout(String reason) {
        if (!running) return;
        JsonObject p = new JsonObject();
        p.addProperty("reason", reason);
        sendEnvelope("LOGOUT", p, currentExamId, true);
    }

    public boolean isConnected() {
        return running && socket != null && !socket.isClosed();
    }

    public void close() {
        intentionalClose = true;
        running = false;
        CryptoService.wipe(sessionKey);
        sessionKey = null;
        try {
            if (socket != null) socket.close();
        } catch (IOException ignored) {
        }
    }

    private void sendEnvelope(String type, JsonObject payload, String examId, boolean sign) {
        long ts = sign ? timerService.currentServerTimeMs() : System.currentTimeMillis();
        String nonce = CryptoService.generateNonceHex(16);
        String hmac = "";
        if (sign) {
            if (sessionKey == null) throw new IllegalStateException("Session key not initialized");
            try {
                hmac = CryptoService.computeMessageHmac(sessionKey, type, studentId, examId, nonce, ts, payload);
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("HMAC computation failed", e);
            }
        }
        JsonObject env = new JsonObject();
        env.addProperty("type", type);
        env.addProperty("student_id", studentId);
        env.addProperty("exam_id", examId);
        env.addProperty("nonce", nonce);
        env.addProperty("timestamp", ts);
        env.add("payload", payload);
        env.addProperty("hmac", hmac);

        String line = GSON.toJson(env);
        boolean writeFailed = false;
        synchronized (sendLock) {
            if (writer != null) {
                writer.println(line);
                writer.flush();
                writeFailed = writer.checkError();
            }
        }
        if (writeFailed && !intentionalClose && running && sign) {
            tamperGuard.wipeTrackedPackage();
            running = false;
            listener.onConnectionLost("Disconnected from Admin laptop while sending " + type + ".");
        }
    }
}
