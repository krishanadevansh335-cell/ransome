import os
import sys
import time
import tempfile
import shutil
from pathlib import Path

WORKSPACE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, WORKSPACE)

from backend.monitor import SystemMonitorService, validate_monitored_directory

def test_dynamic_portability_and_directory_switching(tmp_path, monkeypatch):
    import backend.monitor as monitor_mod
    monkeypatch.setattr(monitor_mod, "SETTINGS_FILE", tmp_path / "settings.json")
    print("=== 1. TEST STARTUP WITH EMPTY SETTINGS ===")
    monitor = SystemMonitorService()
    settings = monitor.get_settings()
    status = monitor.get_status()
    print("Initial monitored_directory:", repr(monitor.monitored_directory))
    print("Settings monitored_directories:", settings.get("monitored_directories"))
    print("Status status:", status.get("status"))
    print("Status active:", status.get("active"))
    
    assert monitor.monitored_directory == ""
    assert settings.get("monitored_directories") == []
    assert status.get("active") is False
    assert status.get("status") == "idle"

    # Verify starting without directory returns False and remains idle
    start_result = monitor.start()
    print("Start without directory returned:", start_result)
    assert start_result is False
    assert monitor.is_running is False

    # Create temporary Folder A outside repository
    temp_dir_a = tempfile.mkdtemp(prefix="rg_test_folder_a_")
    temp_dir_b = tempfile.mkdtemp(prefix="rg_test_folder_b_")
    print(f"Created Temp Folder A: {temp_dir_a}")
    print(f"Created Temp Folder B: {temp_dir_b}")

    try:
        print("\n=== 2. SELECT & START FOLDER A ===")
        res_a = monitor.set_monitored_directory(temp_dir_a)
        print("set_monitored_directory(A) result:", res_a)
        assert res_a.get("status") == "updated"
        assert res_a.get("monitored_directory") == str(Path(temp_dir_a).resolve())

        started_a = monitor.start()
        print("Start with Folder A:", started_a)
        assert started_a is True
        assert monitor.is_running is True
        time.sleep(0.5)

        # Trigger filesystem events in Folder A
        test_file_a = os.path.join(temp_dir_a, "test_file.txt")
        renamed_file_a = os.path.join(temp_dir_a, "test_file.renamed")

        print("Creating file...")
        with open(test_file_a, "w") as f:
            f.write("initial content")
        time.sleep(0.6)

        print("Modifying file...")
        with open(test_file_a, "a") as f:
            f.write(" + modified content")
        time.sleep(0.6)

        print("Renaming file...")
        os.rename(test_file_a, renamed_file_a)
        time.sleep(0.6)

        print("Deleting file...")
        os.remove(renamed_file_a)
        time.sleep(0.6)

        events_a = list(monitor.events_buffer)
        types_captured_a = {e.get("event_type") for e in events_a}
        print("Events captured in Folder A:", len(events_a), types_captured_a)
        assert "CREATED" in types_captured_a or "MODIFIED" in types_captured_a
        assert "RENAMED" in types_captured_a or any(e.get("event_type") == "RENAMED" for e in events_a)

        print("\n=== 3. SWITCH TO FOLDER B ===")
        observer_a = monitor.observer
        res_b = monitor.set_monitored_directory(temp_dir_b)
        print("set_monitored_directory(B) result:", res_b)
        assert res_b.get("status") == "updated"
        assert res_b.get("monitored_directory") == str(Path(temp_dir_b).resolve())
        assert monitor.is_running is True
        observer_b = monitor.observer

        # Ensure observer switched cleanly (different observer instance, old stopped)
        assert observer_a is not observer_b
        time.sleep(0.5)

        # Trigger events in Folder B
        test_file_b = os.path.join(temp_dir_b, "folder_b_test.txt")
        with open(test_file_b, "w") as f:
            f.write("Folder B content")
        time.sleep(0.6)

        with open(test_file_b, "a") as f:
            f.write(" + more content")
        time.sleep(0.6)

        events_b = [e for e in monitor.events_buffer if temp_dir_b in str(e.get("file_path", ""))]
        print("Folder B specific events captured:", len(events_b))
        assert len(events_b) > 0

        print("\n=== 4. STOP MONITORING ===")
        stopped = monitor.stop()
        print("Stop result:", stopped)
        assert stopped is True
        assert monitor.is_running is False
        assert monitor.observer is None

        # Verify recent directories history in settings
        final_settings = monitor.get_settings()
        print("Final settings monitored_directories:", final_settings.get("monitored_directories"))
        print("Final settings recent_monitored_directories:", final_settings.get("recent_monitored_directories"))
        assert str(Path(temp_dir_b).resolve()) in final_settings.get("recent_monitored_directories")

        print("\nALL DIRECTORY SWITCHING AND PORTABILITY TESTS PASSED!")

    finally:
        monitor.stop()
        shutil.rmtree(temp_dir_a, ignore_errors=True)
        shutil.rmtree(temp_dir_b, ignore_errors=True)
        # Restore clean empty settings.json
        with open(os.path.join(WORKSPACE, "monitoring", "settings.json"), "w") as f:
            f.write('{\n  "detection_sensitivity": "BALANCED",\n  "notification_preference": "ALL",\n  "monitored_directories": [],\n  "recent_monitored_directories": [],\n  "response_mode": "DETECT_ALERT_LOG_REPORT"\n}\n')

if __name__ == "__main__":
    test_dynamic_portability_and_directory_switching()
