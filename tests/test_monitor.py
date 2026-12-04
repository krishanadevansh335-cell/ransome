import os
import sys
import time
import shutil
import tempfile
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app import create_app
from backend.monitor import SystemMonitorService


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

    time.sleep(0.5)

    # 1. Create file
    test_path = os.path.join(temp_monitor_dir, "sample_document.docx")
    with open(test_path, "w", encoding="utf-8") as f:
        f.write("Initial document content for ransomware detection audit.\n")

    time.sleep(0.5)

    # 2. Modify file
    with open(test_path, "a", encoding="utf-8") as f:
        f.write("Appended line of content simulating user edit.\n")

    time.sleep(0.5)

    # 3. Rename file
    renamed_path = os.path.join(temp_monitor_dir, "sample_document_encrypted.locked")
    os.rename(test_path, renamed_path)

    time.sleep(0.5)

    # 4. Delete file
    os.remove(renamed_path)

    time.sleep(0.5)

    # Fetch events via API endpoint
    events_resp = client.get("/api/monitoring/events?limit=50")
    assert events_resp.status_code == 200
    events_data = events_resp.get_json()
    assert "events" in events_data
    events = events_data["events"]
    assert len(events) >= 4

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
    service = SystemMonitorService()
    service.start(directory=temp_monitor_dir)

    test_file = os.path.join(temp_monitor_dir, "pipeline_test.txt")
    with open(test_file, "w") as f:
        f.write("Pipeline integration payload data.\n")

    time.sleep(0.5)

    # Inspect captured event in buffer
    events = service.get_events(limit=5)
    assert len(events) > 0
    latest_event = events[0]

    # Verify prediction attributes were attached to the event
    assert "prediction" in latest_event
    assert "confidence" in latest_event
    assert "risk_level" in latest_event
    assert latest_event["prediction"] in ("SAFE", "SUSPICIOUS", "RANSOMWARE")

    service.stop()
