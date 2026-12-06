package com.examsec;

import com.google.gson.Gson;
import com.google.gson.JsonObject;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Runtime configuration for the Student Kiosk application loaded from config.json.
 */
public class AppConfig {
    public String defaultAdminIp = "192.168.137.1";
    public int serverPort = 5050;
    public boolean allowInternalCamera = true;
    public int maxWrongAttempts = 3;
    public int clockSkewSeconds = 30;
    public int precheckIntervalMs = 2000;
    public int internetProbeTimeoutMs = 2000;

    public static AppConfig load() {
        AppConfig cfg = new AppConfig();
        Path[] candidates = new Path[] {
                Paths.get("config.json"),
                Paths.get("student_java", "config.json")
        };
        for (Path p : candidates) {
            if (Files.isRegularFile(p)) {
                try {
                    String raw = Files.readString(p, StandardCharsets.UTF_8);
                    JsonObject obj = new Gson().fromJson(raw, JsonObject.class);
                    if (obj != null) {
                        if (obj.has("default_admin_ip")) cfg.defaultAdminIp = obj.get("default_admin_ip").getAsString();
                        if (obj.has("server_port")) cfg.serverPort = obj.get("server_port").getAsInt();
                        if (obj.has("ALLOW_INTERNAL_CAMERA")) cfg.allowInternalCamera = obj.get("ALLOW_INTERNAL_CAMERA").getAsBoolean();
                        if (obj.has("max_wrong_attempts")) cfg.maxWrongAttempts = obj.get("max_wrong_attempts").getAsInt();
                        if (obj.has("clock_skew_seconds")) cfg.clockSkewSeconds = obj.get("clock_skew_seconds").getAsInt();
                        if (obj.has("precheck_interval_ms")) cfg.precheckIntervalMs = obj.get("precheck_interval_ms").getAsInt();
                        if (obj.has("internet_probe_timeout_ms")) cfg.internetProbeTimeoutMs = obj.get("internet_probe_timeout_ms").getAsInt();
                    }
                    break;
                } catch (IOException ignored) {
                }
            }
        }
        return cfg;
    }

    /**
     * Returns an OS-appropriate app-private folder for transient encrypted packages.
     */
    public static Path getPrivateStorageDir() {
        String os = System.getProperty("os.name", "").toLowerCase();
        Path base;
        if (os.contains("win")) {
            String localAppData = System.getenv("LOCALAPPDATA");
            base = (localAppData != null && !localAppData.isBlank())
                    ? Paths.get(localAppData)
                    : Paths.get(System.getProperty("user.home"), "AppData", "Local");
        } else {
            base = Paths.get(System.getProperty("user.home"), ".local", "share");
        }
        return base.resolve("ExamSecStudent").resolve("private");
    }
}
