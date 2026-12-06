package com.examsec;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.TreeMap;

/**
 * Cross-language compatible cryptographic service matching admin_python/crypto_utils.py.
 */
public final class CryptoService {
    public static final int KEY_SIZE = 32;
    public static final int NONCE_SIZE = 12;
    public static final int TAG_BITS = 128;
    public static final int TAG_BYTES = 16;

    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Gson COMPACT_GSON = new GsonBuilder().disableHtmlEscaping().create();

    private CryptoService() {}

    public static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return toHex(md.digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static String generateNonceHex(int numBytes) {
        byte[] buf = new byte[numBytes];
        SECURE_RANDOM.nextBytes(buf);
        return toHex(buf);
    }

    public static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    public static byte[] deriveSessionKey(String enrollmentPin, String studentId, String challengeHex, int iterations)
            throws GeneralSecurityException {
        if (enrollmentPin == null || enrollmentPin.isEmpty()) {
            throw new IllegalArgumentException("Enrollment PIN must not be empty.");
        }
        String saltStr = "ExamSec-Session:" + studentId + ":" + challengeHex;
        char[] pinChars = enrollmentPin.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(pinChars, saltStr.getBytes(StandardCharsets.UTF_8), iterations, KEY_SIZE * 8);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return skf.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
            Arrays.fill(pinChars, '\0');
        }
    }

    public static String canonicalJson(JsonElement element) {
        if (element == null || element.isJsonNull()) {
            return "null";
        }
        if (element.isJsonPrimitive()) {
            return COMPACT_GSON.toJson(element);
        }
        if (element.isJsonArray()) {
            JsonArray arr = element.getAsJsonArray();
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < arr.size(); i++) {
                if (i > 0) sb.append(",");
                sb.append(canonicalJson(arr.get(i)));
            }
            sb.append("]");
            return sb.toString();
        }
        JsonObject obj = element.getAsJsonObject();
        TreeMap<String, JsonElement> sorted = new TreeMap<>();
        for (Map.Entry<String, JsonElement> entry : obj.entrySet()) {
            sorted.put(entry.getKey(), entry.getValue());
        }
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, JsonElement> entry : sorted.entrySet()) {
            if (!first) sb.append(",");
            first = false;
            sb.append(COMPACT_GSON.toJson(entry.getKey())).append(":").append(canonicalJson(entry.getValue()));
        }
        sb.append("}");
        return sb.toString();
    }

    public static String canonicalMessageString(
            String msgType,
            String studentId,
            String examId,
            String nonce,
            long timestamp,
            JsonObject payload
    ) {
        JsonObject safePayload = payload == null ? new JsonObject() : payload;
        return msgType + "|" + studentId + "|" + examId + "|" + nonce + "|" + timestamp + "|" + canonicalJson(safePayload);
    }

    public static String computeMessageHmac(
            byte[] sessionKey,
            String msgType,
            String studentId,
            String examId,
            String nonce,
            long timestamp,
            JsonObject payload
    ) throws GeneralSecurityException {
        String canonical = canonicalMessageString(msgType, studentId, examId, nonce, timestamp, payload);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(sessionKey, "HmacSHA256"));
        byte[] digest = mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8));
        return toHex(digest);
    }

    public static boolean verifyMessageHmac(byte[] sessionKey, JsonObject envelope) {
        if (sessionKey == null || envelope == null || !envelope.has("hmac")) {
            return false;
        }
        String received = envelope.get("hmac").getAsString();
        if (received == null || received.length() != 64) {
            return false;
        }
        try {
            String type = envelope.get("type").getAsString();
            String studentId = envelope.get("student_id").getAsString();
            String examId = envelope.get("exam_id").getAsString();
            String nonce = envelope.get("nonce").getAsString();
            long timestamp = envelope.get("timestamp").getAsLong();
            JsonObject payload = envelope.has("payload") && envelope.get("payload").isJsonObject()
                    ? envelope.getAsJsonObject("payload")
                    : new JsonObject();
            String expected = computeMessageHmac(sessionKey, type, studentId, examId, nonce, timestamp, payload);
            return MessageDigest.isEqual(
                    expected.getBytes(StandardCharsets.US_ASCII),
                    received.toLowerCase().getBytes(StandardCharsets.US_ASCII)
            );
        } catch (Exception e) {
            return false;
        }
    }

    public static byte[] decryptAesGcm(byte[] packageBytes, byte[] key) throws GeneralSecurityException {
        if (key == null || key.length != KEY_SIZE) {
            throw new IllegalArgumentException("AES-256 key must be 32 bytes.");
        }
        if (packageBytes == null || packageBytes.length < NONCE_SIZE + TAG_BYTES) {
            throw new IllegalArgumentException("Encrypted package is truncated or malformed.");
        }
        byte[] nonce = Arrays.copyOfRange(packageBytes, 0, NONCE_SIZE);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
        return cipher.doFinal(packageBytes, NONCE_SIZE, packageBytes.length - NONCE_SIZE);
    }

    public static byte[] unwrapKeyFromSession(String wrappedBase64, byte[] sessionKey) throws GeneralSecurityException {
        byte[] raw = Base64.getDecoder().decode(wrappedBase64);
        byte[] unwrapped = decryptAesGcm(raw, sessionKey);
        if (unwrapped.length != KEY_SIZE) {
            throw new IllegalArgumentException("Unwrapped exam key has invalid length.");
        }
        return unwrapped;
    }

    public static String encodeGroupedBase32(byte[] key) {
        if (key == null || key.length != KEY_SIZE) {
            throw new IllegalArgumentException("Expected 32-byte key.");
        }
        StringBuilder raw = new StringBuilder(52);
        int buffer = 0;
        int bitsLeft = 0;
        for (byte b : key) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                bitsLeft -= 5;
                raw.append(BASE32_ALPHABET.charAt((buffer >> bitsLeft) & 0x1F));
            }
        }
        if (bitsLeft > 0) {
            raw.append(BASE32_ALPHABET.charAt((buffer << (5 - bitsLeft)) & 0x1F));
        }
        StringBuilder grouped = new StringBuilder();
        for (int i = 0; i < raw.length(); i++) {
            if (i > 0 && i % 4 == 0) grouped.append('-');
            grouped.append(raw.charAt(i));
        }
        return grouped.toString();
    }

    public static byte[] decodeGroupedBase32(String grouped) {
        if (grouped == null) {
            throw new IllegalArgumentException("Exam key is null.");
        }
        StringBuilder cleaned = new StringBuilder();
        for (int i = 0; i < grouped.length(); i++) {
            char ch = Character.toUpperCase(grouped.charAt(i));
            if (ch == '-' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '=') {
                continue;
            }
            if (BASE32_ALPHABET.indexOf(ch) < 0) {
                throw new IllegalArgumentException("Invalid Base32 character '" + ch + "' in exam key.");
            }
            cleaned.append(ch);
        }
        if (cleaned.length() != 52) {
            throw new IllegalArgumentException("Expected 52 Base32 characters for 256-bit key.");
        }
        byte[] out = new byte[KEY_SIZE];
        int buffer = 0;
        int bitsLeft = 0;
        int idx = 0;
        for (int i = 0; i < cleaned.length(); i++) {
            int val = BASE32_ALPHABET.indexOf(cleaned.charAt(i));
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                bitsLeft -= 8;
                out[idx++] = (byte) ((buffer >> bitsLeft) & 0xFF);
            }
        }
        if (idx != KEY_SIZE) {
            throw new IllegalArgumentException("Failed to decode 32-byte key.");
        }
        return out;
    }

    public static void wipe(byte[] data) {
        if (data != null) {
            Arrays.fill(data, (byte) 0);
        }
    }

    public static void wipe(char[] data) {
        if (data != null) {
            Arrays.fill(data, '\0');
        }
    }
}
