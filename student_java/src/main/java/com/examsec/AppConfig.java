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
    public String mode = "NETWORK";
    public String defaultAdminIp = "192.168.137.1";
    public int serverPort = 5050;
    public boolean allowInternalCamera = true;
    public int maxWrongAttempts = 3;
    public int clockSkewSeconds = 30;
    public int precheckIntervalMs = 2000;
    public int internetProbeTimeoutMs = 2000;
    public boolean kioskFullscreen = false;
    public String cameraMode = "SHARED";
    public boolean showPreview = true;
    public boolean demoControls = true;

    public record CliOptions(String studentId, String nodeId, String windowTitle, int x, int y, String pin) {}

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
                        if (obj.has("mode")) cfg.mode = obj.get("mode").getAsString();
                        if (obj.has("kiosk_fullscreen")) cfg.kioskFullscreen = obj.get("kiosk_fullscreen").getAsBoolean();
                        if (obj.has("camera_mode")) cfg.cameraMode = obj.get("camera_mode").getAsString();
                        if (obj.has("show_preview")) cfg.showPreview = obj.get("show_preview").getAsBoolean();
                        if (obj.has("demo_controls")) cfg.demoControls = obj.get("demo_controls").getAsBoolean();
                    }
                    break;
                } catch (IOException ignored) {
                }
            }
        }
        return cfg;
    }

    public static CliOptions parseCli(String[] args) {
        String studentId = "";
        String nodeId = "";
        String title = "";
        int x = -1;
        int y = -1;
        String pin = "";
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if (i + 1 >= args.length) continue;
            switch (arg) {
                case "--student-id" -> studentId = args[++i];
                case "--node" -> nodeId = args[++i];
                case "--window-title" -> title = args[++i];
                case "--window-pos" -> {
                    String[] pos = args[++i].split(",", -1);
                    if (pos.length == 2) {
                        x = Integer.parseInt(pos[0].trim());
                        y = Integer.parseInt(pos[1].trim());
                    }
                }
                case "--pin" -> pin = args[++i];
                default -> { }
            }
        }
        return new CliOptions(studentId, nodeId, title, x, y, pin);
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
