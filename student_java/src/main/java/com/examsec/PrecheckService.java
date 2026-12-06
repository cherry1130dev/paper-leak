package com.examsec;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Continuous pre-exam and in-exam environment security check:
 *  - No external camera/webcam (respects ALLOW_INTERNAL_CAMERA config flag)
 *  - No external USB HID keyboard (built-in laptop keyboard allowed)
 *  - No internet access (8.8.8.8:53, 1.1.1.1:443, DNS example.com must fail)
 *  - No active Ethernet / mobile-data / USB-tethering adapters other than admin Wi-Fi
 */
public class PrecheckService {

    public record CheckResult(boolean passed, List<String> issues) {}

    public interface SystemProbe {
        boolean isWindows();
        String runCommand(List<String> command, int timeoutSeconds) throws IOException, InterruptedException;
        boolean canConnectTcp(String host, int port, int timeoutMs);
        boolean canResolveDns(String hostname);
        List<AdapterInfo> listUpAdapters();
    }

    public record AdapterInfo(String name, String displayName) {}

    public static class DefaultSystemProbe implements SystemProbe {
        @Override
        public boolean isWindows() {
            return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        }

        @Override
        public String runCommand(List<String> command, int timeoutSeconds) throws IOException, InterruptedException {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(true);
            Process proc = pb.start();
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line).append('\n');
                }
            }
            proc.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            return sb.toString().trim();
        }

        @Override
        public boolean canConnectTcp(String host, int port, int timeoutMs) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress(host, port), timeoutMs);
                return true;
            } catch (IOException e) {
                return false;
            }
        }

        @Override
        public boolean canResolveDns(String hostname) {
            try {
                InetAddress.getByName(hostname);
                return true;
            } catch (Exception e) {
                return false;
            }
        }

        @Override
        public List<AdapterInfo> listUpAdapters() {
            List<AdapterInfo> list = new ArrayList<>();
            try {
                Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
                if (ifaces != null) {
                    for (NetworkInterface ni : Collections.list(ifaces)) {
                        if (ni.isUp() && !ni.isLoopback()) {
                            list.add(new AdapterInfo(
                                    ni.getName() != null ? ni.getName() : "",
                                    ni.getDisplayName() != null ? ni.getDisplayName() : ""
                            ));
                        }
                    }
                }
            } catch (Exception ignored) {
            }
            return list;
        }
    }

    private final AppConfig config;
    private final SystemProbe probe;
    private ScheduledExecutorService executor;

    public PrecheckService(AppConfig config) {
        this(config, new DefaultSystemProbe());
    }

    public PrecheckService(AppConfig config, SystemProbe probe) {
        this.config = config;
        this.probe = probe;
    }

    public void startLoop(Consumer<CheckResult> listener) {
        stopLoop();
        executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "PrecheckLoop");
            t.setDaemon(true);
            return t;
        });
        long interval = Math.max(500, config.precheckIntervalMs);
        executor.scheduleWithFixedDelay(() -> {
            try {
                listener.accept(runSingleCheck());
            } catch (Exception e) {
                listener.accept(new CheckResult(false, List.of("Pre-check error: " + e.getMessage())));
            }
        }, 0, interval, TimeUnit.MILLISECONDS);
    }

    public void stopLoop() {
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
    }

    public CheckResult runSingleCheck() {
        List<String> issues = new ArrayList<>();
        checkCameras(issues);
        checkKeyboards(issues);
        checkNetworkAndInternet(issues);
        return new CheckResult(issues.isEmpty(), List.copyOf(issues));
    }

    void checkCameras(List<String> issues) {
        if (probe.isWindows()) {
            String psCmd = "Get-PnpDevice -Class Camera,Image -Status OK -ErrorAction SilentlyContinue | "
                    + "ForEach-Object { "
                    + "$cap = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_Capabilities' -ErrorAction SilentlyContinue).Data; "
                    + "[PSCustomObject]@{ FriendlyName=$_.FriendlyName; InstanceId=$_.InstanceId; Manufacturer=$_.Manufacturer; Removable=[bool]($cap -band 4) } "
                    + "} | ConvertTo-Json -Compress";
            try {
                String out = probe.runCommand(List.of("powershell.exe", "-NoProfile", "-Command", psCmd), 4);
                evaluateWindowsCamerasJson(out, config.allowInternalCamera, issues);
            } catch (Exception e) {
                issues.add("Unable to verify camera devices on Windows: " + e.getMessage());
            }
        } else {
            try {
                String out = probe.runCommand(List.of("lsusb"), 4);
                evaluateLinuxUsbCameras(out, config.allowInternalCamera, issues);
            } catch (Exception e) {
                issues.add("Unable to run lsusb for camera check: " + e.getMessage());
            }
        }
    }

    static void evaluateWindowsCamerasJson(String jsonOut, boolean allowInternalCamera, List<String> issues) {
        List<JsonObject> devices = parseJsonObjectOrArray(jsonOut);
        if (devices.isEmpty()) {
            return;
        }
        if (!allowInternalCamera) {
            for (JsonObject d : devices) {
                String name = getStr(d, "FriendlyName", "Unknown Camera");
                issues.add("Camera detected ('" + name + "'). Disable all cameras (ALLOW_INTERNAL_CAMERA=false).");
            }
            return;
        }
        if (devices.size() > 1) {
            issues.add("Multiple cameras connected (" + devices.size() + "). Unplug all external webcams.");
            return;
        }
        JsonObject cam = devices.get(0);
        String name = getStr(cam, "FriendlyName", "Camera");
        String inst = getStr(cam, "InstanceId", "").toUpperCase(Locale.ROOT);
        String mfg = getStr(cam, "Manufacturer", "").toUpperCase(Locale.ROOT);
        boolean removable = cam.has("Removable") && !cam.get("Removable").isJsonNull() && cam.get("Removable").getAsBoolean();

        String combined = (name + " " + mfg).toUpperCase(Locale.ROOT);
        boolean clearlyExternalBrand = combined.contains("LOGITECH")
                || combined.contains("ELGATO")
                || combined.contains("RAZER")
                || combined.contains("LIFECAM")
                || combined.contains("BRIO")
                || combined.contains("C920")
                || combined.contains("C922")
                || combined.contains("C270")
                || combined.contains("OBSBOT");
        boolean clearlyInternal = combined.contains("INTEGRATED")
                || combined.contains("BUILT-IN")
                || combined.contains("TRUEVISION")
                || combined.contains("EASYCAMERA")
                || combined.contains("FACETIME")
                || inst.startsWith("ACPI\\");

        if (removable || (clearlyExternalBrand && !clearlyInternal)) {
            issues.add("External USB webcam detected: '" + name + "'. Unplug it before continuing.");
        }
    }

    static void evaluateLinuxUsbCameras(String lsusbOut, boolean allowInternalCamera, List<String> issues) {
        if (lsusbOut == null || lsusbOut.isBlank()) return;
        String[] lines = lsusbOut.split("\\R");
        List<String> cams = new ArrayList<>();
        for (String line : lines) {
            String lower = line.toLowerCase(Locale.ROOT);
            if (lower.contains("webcam") || lower.contains("camera") || lower.contains("video") || lower.contains("uvc")) {
                cams.add(line.trim());
            }
        }
        if (!allowInternalCamera && !cams.isEmpty()) {
            issues.add("Camera detected via lsusb: " + cams.get(0));
        } else if (allowInternalCamera && cams.size() > 1) {
            issues.add("Multiple USB cameras detected via lsusb. Unplug external webcam.");
        } else if (allowInternalCamera && cams.size() == 1) {
            String c = cams.get(0).toLowerCase(Locale.ROOT);
            if (c.contains("logitech") || c.contains("elgato") || c.contains("razer")) {
                issues.add("External USB camera detected via lsusb: " + cams.get(0));
            }
        }
    }

    void checkKeyboards(List<String> issues) {
        if (probe.isWindows()) {
            String psCmd = "Get-PnpDevice -Class Keyboard -Status OK -ErrorAction SilentlyContinue | "
                    + "ForEach-Object { "
                    + "$cap = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_Capabilities' -ErrorAction SilentlyContinue).Data; "
                    + "[PSCustomObject]@{ FriendlyName=$_.FriendlyName; InstanceId=$_.InstanceId; Service=$_.Service; Removable=[bool]($cap -band 4) } "
                    + "} | ConvertTo-Json -Compress";
            try {
                String out = probe.runCommand(List.of("powershell.exe", "-NoProfile", "-Command", psCmd), 4);
                evaluateWindowsKeyboardsJson(out, issues);
            } catch (Exception e) {
                issues.add("Unable to verify keyboard devices on Windows: " + e.getMessage());
            }
        } else {
            try {
                String out = probe.runCommand(List.of("lsusb"), 4);
                evaluateLinuxUsbKeyboards(out, issues);
            } catch (Exception e) {
                issues.add("Unable to run lsusb for keyboard check: " + e.getMessage());
            }
        }
    }

    static void evaluateWindowsKeyboardsJson(String jsonOut, List<String> issues) {
        List<JsonObject> devices = parseJsonObjectOrArray(jsonOut);
        for (JsonObject kb : devices) {
            String name = getStr(kb, "FriendlyName", "Keyboard");
            String inst = getStr(kb, "InstanceId", "").toUpperCase(Locale.ROOT);
            String svc = getStr(kb, "Service", "").toUpperCase(Locale.ROOT);
            boolean hasRemovable = kb.has("Removable") && !kb.get("Removable").isJsonNull();
            boolean removable = hasRemovable && kb.get("Removable").getAsBoolean();

            boolean isBuiltIn = inst.startsWith("ACPI\\") || svc.equals("I8042PRT")
                    || (name.toUpperCase(Locale.ROOT).contains("PS/2") && !removable);
            if (isBuiltIn) {
                continue;
            }
            boolean isUsbHid = inst.startsWith("USB\\") || inst.startsWith("HID\\VID_") || svc.equals("KBDHID");
            if (removable || isUsbHid) {
                issues.add("External/USB keyboard detected: '" + name + "' (" + inst + "). Unplug external keyboards.");
            }
        }
    }

    static void evaluateLinuxUsbKeyboards(String lsusbOut, List<String> issues) {
        if (lsusbOut == null || lsusbOut.isBlank()) return;
        for (String line : lsusbOut.split("\\R")) {
            String lower = line.toLowerCase(Locale.ROOT);
            if (lower.contains("keyboard")) {
                issues.add("External USB keyboard detected via lsusb: " + line.trim());
            }
        }
    }

    void checkNetworkAndInternet(List<String> issues) {
        int timeout = Math.max(500, config.internetProbeTimeoutMs);
        if (probe.canConnectTcp("8.8.8.8", 53, timeout)) {
            issues.add("Internet access detected (8.8.8.8:53 reachable). Disconnect internet completely.");
        }
        if (probe.canConnectTcp("1.1.1.1", 443, timeout)) {
            issues.add("Internet access detected (1.1.1.1:443 reachable). Disconnect internet completely.");
        }
        if (probe.canResolveDns("example.com")) {
            issues.add("External DNS resolution succeeded (example.com). Ensure hotspot has NO internet.");
        }

        int wifiCount = 0;
        for (AdapterInfo ad : probe.listUpAdapters()) {
            String desc = (ad.name() + " " + ad.displayName()).toLowerCase(Locale.ROOT);
            // Ignore common software virtual/loopback adapters
            if (desc.contains("loopback")
                    || desc.contains("vethernet")
                    || desc.contains("hyper-v")
                    || desc.contains("wsl")
                    || desc.contains("vmware")
                    || desc.contains("virtualbox")
                    || desc.contains("teredo")
                    || desc.contains("isatap")
                    || desc.contains("bluetooth")
                    || desc.contains("wi-fi direct")
                    || desc.contains("microsoft kernel debug")) {
                continue;
            }
            if (desc.contains("ethernet") || desc.startsWith("eth") || desc.startsWith("enp")
                    || desc.contains("realtek pcie gbe") || desc.contains("intel(r) ethernet")) {
                issues.add("Active Ethernet adapter detected ('" + ad.displayName() + "'). Unplug/disable Ethernet.");
            } else if (desc.contains("cellular") || desc.contains("wwan") || desc.contains("mobile broadband")
                    || desc.contains("rndis") || desc.contains("usb sharing") || desc.contains("tether")) {
                issues.add("Active Cellular/USB-tethering adapter detected ('" + ad.displayName() + "'). Turn off mobile data/tethering.");
            } else if (desc.contains("wi-fi") || desc.contains("wifi") || desc.contains("wireless") || desc.contains("wlan")) {
                wifiCount++;
            }
        }
        if (wifiCount > 1) {
            issues.add("Multiple active Wi-Fi adapters detected (" + wifiCount + "). Keep only the Admin hotspot Wi-Fi active.");
        }
    }

    private static List<JsonObject> parseJsonObjectOrArray(String raw) {
        List<JsonObject> list = new ArrayList<>();
        if (raw == null || raw.isBlank()) {
            return list;
        }
        try {
            JsonElement el = JsonParser.parseString(raw.trim());
            if (el.isJsonObject()) {
                list.add(el.getAsJsonObject());
            } else if (el.isJsonArray()) {
                JsonArray arr = el.getAsJsonArray();
                for (JsonElement item : arr) {
                    if (item.isJsonObject()) {
                        list.add(item.getAsJsonObject());
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return list;
    }

    private static String getStr(JsonObject obj, String key, String def) {
        if (obj.has(key) && !obj.get(key).isJsonNull()) {
            return obj.get(key).getAsString();
        }
        return def;
    }
}
