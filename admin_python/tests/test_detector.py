from proctor.detector import Detection, Detector


def test_detector_debounces_phone_and_tracks_warning_duration():
    detector = Detector(
        phone_confidence=0.50,
        phone_consecutive_frames=3,
        no_person_seconds=10,
        multi_person_seconds=3,
    )
    assert detector.feed([Detection("person", 0.9), Detection("cell phone", 0.49)], 0) == []
    assert detector.feed([Detection("person", 0.9), Detection("cell phone", 0.80)], 1) == []
    assert detector.feed([Detection("person", 0.9), Detection("cell phone", 0.82)], 2) == []
    events = detector.feed([Detection("person", 0.9), Detection("cell phone", 0.85)], 3)
    assert [event.event_type for event in events] == ["PHONE_DETECTED"]

    no_person = Detector(no_person_seconds=10)
    assert no_person.feed([], 100) == []
    assert [e.event_type for e in no_person.feed([], 110)] == ["NO_PERSON"]

    multi = Detector(multi_person_seconds=3)
    assert multi.feed([Detection("person", 0.9), Detection("person", 0.9)], 200) == []
    assert [e.event_type for e in multi.feed([Detection("person", 0.9), Detection("person", 0.9)], 203)] == [
        "MULTIPLE_PERSONS"
    ]
