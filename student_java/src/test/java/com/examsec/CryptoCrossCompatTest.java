package com.examsec;

import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;

import javax.crypto.AEADBadTagException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Cross-language cryptographic compatibility tests between Python crypto_utils.py and Java CryptoService.
 */
public class CryptoCrossCompatTest {

    // Fixed reference vectors generated from admin_python/crypto_utils.py
    private static final String PY_KEY_B32 = "AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4IB-CEQT-CQKR-MFYY-DENB-WHA5-DYPQ";
    private static final String PY_PKG_B64 = "oKGio6Slpqeoqaqro2AdQBauYZ8hF+igdFeDsR3cOGSy5wYqvF5H/xPEFGXyRHfNmQN+/XLxiMW3S2CbZ5G0Thg/";
    private static final String PY_SESSION_KEY_HEX = "2a8dcf0f424a2ea3c6aa1589b2d2ed151afb9c554b7826bc7734425dbf2dc268";
    private static final String PY_HMAC_HEX = "f96d9d013908fc855b789663ad3327c94c312f69f90c44c033f1072cd72d0982";
    private static final String PY_WRAPPED_B64 = "g1rGSrbDAxcxQ73Wp2q+sdrcWR19fqFQyAwzpzHM3z/o6xuyjm/OL3dBEw/2ko93CXQ7qQ4YUtInKVoK";

    @Test
    void testPythonEncryptedAesGcmDecryptsInJava() throws Exception {
        byte[] key = CryptoService.decodeGroupedBase32(PY_KEY_B32);
        assertEquals(32, key.length);
        assertEquals(PY_KEY_B32, CryptoService.encodeGroupedBase32(key));

        byte[] pkg = Base64.getDecoder().decode(PY_PKG_B64);
        byte[] decrypted = CryptoService.decryptAesGcm(pkg, key);
        assertEquals("ExamSec Cross-Compat PDF Payload 2026!", new String(decrypted, StandardCharsets.UTF_8));
    }

    @Test
    void testWrongKeyAndModifiedCiphertextFailGcmTag() throws Exception {
        byte[] key = CryptoService.decodeGroupedBase32(PY_KEY_B32);
        byte[] wrongKey = new byte[32];
        byte[] pkg = Base64.getDecoder().decode(PY_PKG_B64);

        assertThrows(AEADBadTagException.class, () -> CryptoService.decryptAesGcm(pkg, wrongKey));

        byte[] tampered = pkg.clone();
        tampered[tampered.length - 1] ^= 0x01;
        assertThrows(AEADBadTagException.class, () -> CryptoService.decryptAesGcm(tampered, key));
    }

    @Test
    void testPbkdf2SessionKeyHmacAndWrapMatchPython() throws Exception {
        String challengeHex = "ab".repeat(32);
        byte[] sk = CryptoService.deriveSessionKey("482910", "STU001", challengeHex, 10_000);
        assertEquals(PY_SESSION_KEY_HEX, CryptoService.toHex(sk));

        JsonObject payload = new JsonObject();
        payload.addProperty("b", 2);
        payload.addProperty("a", "ok");

        String hmac = CryptoService.computeMessageHmac(
                sk,
                "KEY_REQUEST",
                "STU001",
                "EX1",
                "1234567890abcdef1234567890abcdef",
                1700000000000L,
                payload
        );
        assertEquals(PY_HMAC_HEX, hmac);

        byte[] unwrapped = CryptoService.unwrapKeyFromSession(PY_WRAPPED_B64, sk);
        assertEquals(PY_KEY_B32, CryptoService.encodeGroupedBase32(unwrapped));
    }
}
