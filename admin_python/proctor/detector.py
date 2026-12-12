"""Configurable phone/person detection state machine."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class Detection:
    label: str
    confidence: float
    x1: int = 0
    y1: int = 0
    x2: int = 0
    y2: int = 0


@dataclass(frozen=True)
class ProctorEvent:
    event_type: str
    confidence: float = 0.0
    persons: int = 0
    phones: int = 0


class Detector:
    """Apply consecutive-frame and duration thresholds to detector results."""

    def __init__(
        self,
        phone_confidence: float = 0.50,
        phone_consecutive_frames: int = 3,
        no_person_seconds: float = 10.0,
        multi_person_seconds: float = 3.0,
    ) -> None:
        self.phone_confidence = phone_confidence
        self.phone_consecutive_frames = phone_consecutive_frames
        self.no_person_seconds = no_person_seconds
        self.multi_person_seconds = multi_person_seconds
        self._phone_frames = 0
        self._no_person_since: float | None = None
        self._multi_person_since: float | None = None
        self._phone_violation_sent = False

    def feed(
        self,
        detections: Iterable[Detection],
        timestamp: float | None = None,
    ) -> list[ProctorEvent]:
        now = time.monotonic() if timestamp is None else timestamp
        items = list(detections)
        persons = sum(d.label.lower() == "person" for d in items)
        phones = [
            d.confidence
            for d in items
            if d.label.lower() in {"cell phone", "phone", "mobile phone"}
            and d.confidence >= self.phone_confidence
        ]
        events: list[ProctorEvent] = []

        if phones:
            self._phone_frames += 1
            if self._phone_frames >= self.phone_consecutive_frames and not self._phone_violation_sent:
                events.append(
                    ProctorEvent(
                        "PHONE_DETECTED",
                        confidence=max(phones),
                        persons=persons,
                        phones=len(phones),
                    )
                )
                self._phone_violation_sent = True
        else:
            self._phone_frames = 0

        if persons == 0:
            if self._no_person_since is None:
                self._no_person_since = now
            elif now - self._no_person_since >= self.no_person_seconds:
                events.append(ProctorEvent("NO_PERSON", persons=0, phones=len(phones)))
        else:
            self._no_person_since = None

        if persons > 1:
            if self._multi_person_since is None:
                self._multi_person_since = now
            elif now - self._multi_person_since >= self.multi_person_seconds:
                events.append(
                    ProctorEvent(
                        "MULTIPLE_PERSONS",
                        persons=persons,
                        phones=len(phones),
                    )
                )
        else:
            self._multi_person_since = None

        return events
