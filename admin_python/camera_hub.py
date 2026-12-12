"""Single-camera localhost publisher for the local demo."""

from __future__ import annotations

import argparse
import base64
import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

try:
    import cv2
    import numpy as np
except ImportError:
    cv2 = None
    np = None

from proctor.detector import Detection, Detector


class CameraHub:
    def __init__(
        self,
        config: dict[str, Any],
        host: str = "127.0.0.1",
        port: int = 5051,
        preview: bool = False,
    ) -> None:
        self.config = config
        self.host = host
        self.port = port
        self.detector = Detector(
            phone_confidence=float(config.get("phone_confidence", 0.50)),
            phone_consecutive_frames=int(config.get("phone_consecutive_frames", 3)),
            no_person_seconds=float(config.get("no_person_seconds", 10)),
            multi_person_seconds=float(config.get("multi_person_seconds", 3)),
        )
        self._clients: set[socket.socket] = set()
        self._lock = threading.Lock()
        self._running = False
        self._server: socket.socket | None = None
        self._model: Any = None
        self.preview = preview

    def _load_model(self) -> None:
        weights = Path(__file__).resolve().parent / "models" / "yolov8n.pt"
        if weights.exists():
            try:
                from ultralytics import YOLO

                self._model = YOLO(str(weights))
                return
            except (ImportError, OSError, RuntimeError, ValueError):
                pass
        if cv2 is not None:
            prototxt = Path(__file__).resolve().parent / "models" / "MobileNetSSD_deploy.prototxt"
            caffe = Path(__file__).resolve().parent / "models" / "MobileNetSSD_deploy.caffemodel"
            if prototxt.exists() and caffe.exists():
                self._model = cv2.dnn.readNetFromCaffe(str(prototxt), str(caffe))

    def _detect(self, frame: Any) -> list[Detection]:
        if self._model is None:
            return []
        try:
            if hasattr(self._model, "predict"):
                result = self._model.predict(
                    frame,
                    verbose=False,
                    imgsz=320,
                    conf=0.25,
                    max_det=20,
                )[0]
                detections: list[Detection] = []
                for box in result.boxes:
                    class_id = int(box.cls.item())
                    confidence = float(box.conf.item())
                    xyxy = box.xyxy[0].tolist()
                    bbox = tuple(int(v) for v in xyxy)
                    if class_id == 0:
                        detections.append(Detection("person", confidence, *bbox))
                    elif class_id == 67:
                        detections.append(Detection("cell phone", confidence, *bbox))
                return detections
            blob = cv2.dnn.blobFromImage(frame, 0.007843, (300, 300), 127.5)
            self._model.setInput(blob)
            output = self._model.forward()
            detections = []
            for detection in output[0, 0]:
                confidence = float(detection[2])
                class_id = int(detection[1])
                x1 = int(detection[3] * frame.shape[1])
                y1 = int(detection[4] * frame.shape[0])
                x2 = int(detection[5] * frame.shape[1])
                y2 = int(detection[6] * frame.shape[0])
                if class_id == 15 and confidence >= 0.30:
                    detections.append(Detection("person", confidence, x1, y1, x2, y2))
                elif class_id == 77 and confidence >= 0.30:
                    detections.append(Detection("cell phone", confidence, x1, y1, x2, y2))
            return detections
        except (AttributeError, IndexError, KeyError, RuntimeError, ValueError):
            return []

    def _accept_loop(self) -> None:
        while self._running and self._server is not None:
            try:
                conn, _ = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self._clients.add(conn)
            threading.Thread(target=self._client_loop, args=(conn,), daemon=True).start()

    def _client_loop(self, conn: socket.socket) -> None:
        try:
            while self._running:
                if not conn.recv(1):
                    break
        except OSError:
            pass
        finally:
            with self._lock:
                self._clients.discard(conn)
            conn.close()

    def _broadcast(self, payload: dict[str, Any]) -> None:
        line = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        with self._lock:
            clients = list(self._clients)
        for conn in clients:
            try:
                conn.sendall(line)
            except OSError:
                with self._lock:
                    self._clients.discard(conn)

    def run(self) -> None:
        if cv2 is None:
            raise RuntimeError("opencv-python is required for CameraHub.")
        self._load_model()
        capture = cv2.VideoCapture(0, cv2.CAP_DSHOW)
        if not capture.isOpened():
            capture.release()
            capture = cv2.VideoCapture(0, cv2.CAP_MSMF)
        if not capture.isOpened():
            raise RuntimeError("No camera available.")
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind((self.host, self.port))
        self._server.listen(16)
        self._server.settimeout(0.5)
        self._running = True
        threading.Thread(target=self._accept_loop, daemon=True).start()
        fps = max(1.0, float(self.config.get("fps", 5)))
        interval = 1.0 / fps
        try:
            while self._running:
                ok, frame = capture.read()
                if not ok:
                    time.sleep(interval)
                    continue
                detections = self._detect(frame)
                events = self.detector.feed(detections)
                for detection in detections:
                    if detection.x2 > detection.x1 and detection.y2 > detection.y1:
                        color = (0, 255, 0) if detection.label == "person" else (0, 0, 255)
                        cv2.rectangle(
                            frame,
                            (detection.x1, detection.y1),
                            (detection.x2, detection.y2),
                            color,
                            2,
                        )
                if self.preview:
                    cv2.imshow("CameraHub - Mobile Phone Detection", frame)
                    if cv2.waitKey(1) & 0xFF == ord("q"):
                        self._running = False
                _, jpeg = cv2.imencode(".jpg", frame)
                payload = {
                    "type": "CAMERA_FRAME",
                    "timestamp": int(time.time() * 1000),
                    "frame_b64": base64.b64encode(jpeg.tobytes()).decode("ascii"),
                    "detections": [
                        {"label": d.label, "confidence": d.confidence} for d in detections
                    ],
                    "events": [
                        {
                            "type": e.event_type,
                            "confidence": e.confidence,
                            "persons": e.persons,
                            "phones": e.phones,
                        }
                        for e in events
                    ],
                }
                self._broadcast(payload)
                time.sleep(interval)
        finally:
            capture.release()
            if self.preview:
                cv2.destroyAllWindows()
            self.stop()

    def stop(self) -> None:
        self._running = False
        if self._server is not None:
            self._server.close()
            self._server = None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="admin_python/config.json")
    parser.add_argument("--preview", action="store_true", help="Open a live camera detection window")
    args = parser.parse_args()
    config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    CameraHub(config, preview=args.preview).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
