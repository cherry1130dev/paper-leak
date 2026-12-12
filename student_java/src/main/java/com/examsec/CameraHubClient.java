package com.examsec;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.ArrayList;
import java.util.List;

/** Reads the shared camera feed from the localhost CameraHub. */
public class CameraHubClient {
    public interface Listener {
        void onFrame(byte[] jpeg, int persons, int phones, double phoneConfidence, boolean phoneDetected, List<String> warnings);
    }

    private final Listener listener;
    private volatile boolean running;
    private Socket socket;

    public CameraHubClient(Listener listener) {
        this.listener = listener;
    }

    public void start() {
        running = true;
        Thread thread = new Thread(this::readLoop, "CameraHubClient");
        thread.setDaemon(true);
        thread.start();
    }

    private void readLoop() {
        while (running) {
            try (Socket conn = new Socket("127.0.0.1", 5051)) {
                socket = conn;
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8)
                );
                while (running) {
                    String line = reader.readLine();
                    if (line == null) break;
                    JsonObject msg = JsonParser.parseString(line).getAsJsonObject();
                    byte[] jpeg = Base64.getDecoder().decode(msg.get("frame_b64").getAsString());
                    int persons = 0;
                    int phones = 0;
                    double confidence = 0.0;
                    boolean phoneDetected = false;
                    List<String> warnings = new ArrayList<>();
                    for (var detection : msg.getAsJsonArray("detections")) {
                        JsonObject d = detection.getAsJsonObject();
                        String label = d.get("label").getAsString();
                        double c = d.get("confidence").getAsDouble();
                        if ("person".equals(label)) persons++;
                        if ("cell phone".equals(label) || "phone".equals(label)) {
                            phones++;
                            confidence = Math.max(confidence, c);
                        }
                    }
                    if (msg.has("events")) {
                        for (var event : msg.getAsJsonArray("events")) {
                            if ("PHONE_DETECTED".equals(event.getAsJsonObject().get("type").getAsString())) {
                                phoneDetected = true;
                            } else {
                                warnings.add(event.getAsJsonObject().get("type").getAsString());
                            }
                        }
                    }
                    listener.onFrame(jpeg, persons, phones, confidence, phoneDetected, warnings);
                }
            } catch (IOException ex) {
                if (running) {
                    System.err.println("CameraHub unavailable; retrying: " + ex.getMessage());
                    try {
                        Thread.sleep(1000);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
        }
    }

    public void close() {
        running = false;
        try {
            if (socket != null) socket.close();
        } catch (IOException ignored) {
        }
    }
}
