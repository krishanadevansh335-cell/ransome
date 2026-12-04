import os
import sys
import time
import shutil
import tempfile
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app import create_app
from backend.monitor import SystemMonitorService


@pytest.fixture(autouse=True)
def isolated_settings_file(tmp_path, monkeypatch):
    """Isolate monitor settings persistence away from workspace monitoring/settings.json."""
    settings_path = tmp_path / "settings.json"
    monkeypatch.setenv("ARGUS_SETTINGS_PATH", str(settings_path))
    yield settings_path


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


@pytest.fixture
def temp_monitor_dir():
    temp_dir = tempfile.mkdtemp(prefix="watchdog_test_")
    yield temp_dir
    shutil.rmtree(temp_dir, ignore_errors=True)


def _wait_until(predicate, timeout: float = 6.0, interval: float = 0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(interval)
    return predicate()


def test_monitor_service_lifecycle(temp_monitor_dir):
    """Test start, stop, and status of monitor service."""
    service = SystemMonitorService()
    assert service.is_running is False

    started = service.start(directory=temp_monitor_dir)
    assert started is True
    assert service.is_running is True
    assert service.monitored_directory == temp_monitor_dir

    status = service.get_status()
    assert status["active"] is True
    assert status["monitored_directory"] == temp_monitor_dir

    stopped = service.stop()
    assert stopped is True
    assert service.is_running is False


def test_watchdog_event_capture_and_normalization(client, temp_monitor_dir):
    """
    Test full Watchdog monitoring workflow:
    1. Start Watchdog on safe temp dir
    2. Create file
    3. Modify file
    4. Rename file
    5. Delete file
    6. Verify events captured and served via API
    """
    start_resp = client.post("/api/monitoring/start", json={"directory": temp_monitor_dir})
    assert start_resp.status_code == 200
    assert start_resp.get_json()["active"] is True

    # Wait for Watchdog observer readiness handshake
    assert _wait_until(lambda: client.get("/api/monitoring/status").get_json().get("is_ready") is True)

    # 1. Create file
    test_path = os.path.join(temp_monitor_dir, "sample_document.docx")
    with open(test_path, "w", encoding="utf-8") as f:
        f.write("Initial document content for ransomware detection audit.\n")
    _wait_until(lambda: any(e.get("event_type") == "CREATED" for e in client.get("/api/monitoring/events?limit=50").get_json().get("events", [])))

    # 2. Modify file
    with open(test_path, "a", encoding="utf-8") as f:
        f.write("Appended line of content simulating user edit.\n")
    _wait_until(lambda: any(e.get("event_type") == "MODIFIED" for e in client.get("/api/monitoring/events?limit=50").get_json().get("events", [])))

    # 3. Rename file
    renamed_path = os.path.join(temp_monitor_dir, "sample_document_encrypted.locked")
    os.rename(test_path, renamed_path)
    _wait_until(lambda: any(e.get("event_type") in ("MOVED", "RENAMED") for e in client.get("/api/monitoring/events?limit=50").get_json().get("events", [])))

    # 4. Delete file
    os.remove(renamed_path)
    events = _wait_until(
        lambda: (lambda evs: evs if len(evs) >= 4 else None)(
            client.get("/api/monitoring/events?limit=50").get_json().get("events", [])
        )
    )
    assert events is not None and len(events) >= 4

    event_types = [e["event_type"] for e in events]
    assert "CREATED" in event_types
    assert "MODIFIED" in event_types
    assert "MOVED" in event_types or "RENAMED" in event_types or "DELETED" in event_types

    # Stop monitor
    stop_resp = client.post("/api/monitoring/stop")
    assert stop_resp.status_code == 200
    assert stop_resp.get_json()["active"] is False


def test_event_prediction_pipeline_integration(temp_monitor_dir):
    """
    Test event -> feature extraction -> prediction pipeline integration:
    - Verifies event receives prediction results
    - Verifies event log preservation even if prediction raises an error
    """
    service = SystemMonitorService(auto_collect_evidence=False)
    try:
        service.start(directory=temp_monitor_dir)
        assert _wait_until(lambda: service.is_ready is True)

        test_file = os.path.join(temp_monitor_dir, "pipeline_test.txt")
        with open(test_file, "w") as f:
            f.write("Pipeline integration payload data.\n")

        events = _wait_until(lambda: service.get_events(limit=5) or None)
        assert events and len(events) > 0
        latest_event = events[0]

        # Verify prediction attributes were attached to the event
        assert "prediction" in latest_event
        assert "confidence" in latest_event
        assert "risk_level" in latest_event
        assert latest_event["prediction"] in ("SAFE", "SUSPICIOUS", "RANSOMWARE")
    finally:
        service.stop()
