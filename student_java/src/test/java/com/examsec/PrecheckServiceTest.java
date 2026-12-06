package com.examsec;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class PrecheckServiceTest {

    @Test
    void testCameraPolicyRespectsAllowInternalCameraFlag() {
        String internalCamJson = "[{\"FriendlyName\":\"HP TrueVision HD Camera\",\"InstanceId\":\"USB\\\\VID_04F2&PID_B6D9\\\\0001\",\"Manufacturer\":\"Realtek\",\"Removable\":false}]";

        List<String> issuesAllowed = new ArrayList<>();
        PrecheckService.evaluateWindowsCamerasJson(internalCamJson, true, issuesAllowed);
        assertTrue(issuesAllowed.isEmpty(), "Internal camera should pass when ALLOW_INTERNAL_CAMERA=true");

        List<String> issuesBlocked = new ArrayList<>();
        PrecheckService.evaluateWindowsCamerasJson(internalCamJson, false, issuesBlocked);
        assertFalse(issuesBlocked.isEmpty(), "Internal camera should fail when ALLOW_INTERNAL_CAMERA=false");

        String externalCamJson = "[{\"FriendlyName\":\"Logitech HD Pro Webcam C920\",\"InstanceId\":\"USB\\\\VID_046D&PID_082D\\\\1234\",\"Manufacturer\":\"Logitech\",\"Removable\":true}]";
        List<String> extIssues = new ArrayList<>();
        PrecheckService.evaluateWindowsCamerasJson(externalCamJson, true, extIssues);
        assertFalse(extIssues.isEmpty(), "External USB camera must always fail");
    }

    @Test
    void testKeyboardPolicyAllowsBuiltInAndBlocksUsbKeyboard() {
        String internalKbJson = "{\"FriendlyName\":\"Standard PS/2 Keyboard\",\"InstanceId\":\"ACPI\\\\PNP0303\\\\4&2B1F2&0\",\"Service\":\"i8042prt\",\"Removable\":false}";
        List<String> issuesInternal = new ArrayList<>();
        PrecheckService.evaluateWindowsKeyboardsJson(internalKbJson, issuesInternal);
        assertTrue(issuesInternal.isEmpty());

        String usbKbJson = "[{\"FriendlyName\":\"Standard PS/2 Keyboard\",\"InstanceId\":\"ACPI\\\\PNP0303\\\\4&2B1F2&0\",\"Service\":\"i8042prt\",\"Removable\":false},"
                + "{\"FriendlyName\":\"HID Keyboard Device\",\"InstanceId\":\"HID\\\\VID_046D&PID_C31C\\\\7&1A2B\",\"Service\":\"kbdhid\",\"Removable\":true}]";
        List<String> issuesUsb = new ArrayList<>();
        PrecheckService.evaluateWindowsKeyboardsJson(usbKbJson, issuesUsb);
        assertEquals(1, issuesUsb.size());
        assertTrue(issuesUsb.get(0).contains("External/USB keyboard"));
    }

    @Test
    void testPrecheckNetworkAndAdapterChecks() {
        AppConfig cfg = new AppConfig();
        PrecheckService.SystemProbe cleanProbe = new PrecheckService.SystemProbe() {
            @Override public boolean isWindows() { return true; }
            @Override public String runCommand(List<String> cmd, int t) { return ""; }
            @Override public boolean canConnectTcp(String host, int port, int timeoutMs) { return false; }
            @Override public boolean canResolveDns(String hostname) { return false; }
            @Override public List<PrecheckService.AdapterInfo> listUpAdapters() {
                return List.of(new PrecheckService.AdapterInfo("wlan0", "Intel(R) Wi-Fi 6 AX201"));
            }
        };
        PrecheckService cleanSvc = new PrecheckService(cfg, cleanProbe);
        assertTrue(cleanSvc.runSingleCheck().passed());

        PrecheckService.SystemProbe dirtyProbe = new PrecheckService.SystemProbe() {
            @Override public boolean isWindows() { return true; }
            @Override public String runCommand(List<String> cmd, int t) { return ""; }
            @Override public boolean canConnectTcp(String host, int port, int timeoutMs) { return host.equals("8.8.8.8"); }
            @Override public boolean canResolveDns(String hostname) { return true; }
            @Override public List<PrecheckService.AdapterInfo> listUpAdapters() {
                return List.of(
                        new PrecheckService.AdapterInfo("wlan0", "Wi-Fi"),
                        new PrecheckService.AdapterInfo("eth0", "Realtek PCIe GbE Family Controller Ethernet")
                );
            }
        };
        PrecheckService dirtySvc = new PrecheckService(cfg, dirtyProbe);
        PrecheckService.CheckResult res = dirtySvc.runSingleCheck();
        assertFalse(res.passed());
        assertTrue(res.issues().size() >= 3);
    }
}
