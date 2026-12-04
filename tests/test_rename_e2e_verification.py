import os
import sys
import time
import json
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app import create_app
from backend.monitor import SystemMonitorService
from backend.socket_events import socketio

def test_five_file_rename_pipeline(tmp_path):
    test_dir = tmp_path / "rg_rename_e2e"
    test_dir.mkdir(parents=True, exist_ok=True)

    # 5 disposable test files
    probe_files = [test_dir / f"RG_DISPOSABLE_TEST_{i}.txt" for i in range(1, 6)]
    locked_files = [test_dir / f"RG_DISPOSABLE_TEST_{i}.locked" for i in range(1, 6)]

    # Clean up prior probe files if any
    for f in probe_files + locked_files:
        if f.exists():
            f.unlink()

    # Pre-create initial files before monitoring starts so only renames are observed
    for f in probe_files:
        f.write_text(f"Safe probe content for {f.name}\n", encoding="utf-8")

    time.sleep(0.5)

    app = create_app()
    app.config["TESTING"] = True
    client = app.test_client()

    from backend.monitor import monitor_service
    monitor = monitor_service
    started = monitor.start(directory=str(test_dir))
    assert started is True

    # Capture Socket.IO broadcasts
    captured_socket_events = []
    original_emit = socketio.emit
    def mock_emit(event_name, data, *args, **kwargs):
        captured_socket_events.append((event_name, data))
        try:
            original_emit(event_name, data, *args, **kwargs)
        except Exception:
            pass
    socketio.emit = mock_emit

    try:
        time.sleep(0.5)

        # Perform genuine filesystem renames for 5 files without modifying content
        print("Performing 5 genuine filesystem renames...")
        for src, dst in zip(probe_files, locked_files):
            os.rename(str(src), str(dst))
            time.sleep(0.1)

        time.sleep(1.0)

        # 1. Check Backend Events Buffer
        events_in_buffer = monitor.get_events(limit=50)
        renamed_events_buffer = [e for e in events_in_buffer if e.get("event_type") == "RENAMED" or e.get("type") == "RENAMED"]
        print(f"\n[1] Backend Events Buffer: Total={len(events_in_buffer)}, RENAMED={len(renamed_events_buffer)}")
        assert len(renamed_events_buffer) >= 5, f"Expected at least 5 RENAMED events in buffer, got {len(renamed_events_buffer)}"
        for revt in renamed_events_buffer[:5]:
            print(f"    - ID: {revt.get('id')} | Type: {revt.get('event_type')} | Src: {revt.get('source_path')} -> Dst: {revt.get('destination_path')}")
            assert revt.get("event_type") == "RENAMED"
            assert revt.get("type") == "RENAMED"
            assert revt.get("source_path") is not None
            assert revt.get("destination_path") is not None

        # 2. Check Layer-2 Behavioral Window
        window_res = monitor._finalize_window()
        l2_feats = window_res.get("layer2", {}).get("features", {}) if window_res else {}
        files_renamed_l2 = l2_feats.get("files_renamed", 0)
        renames_per_sec = l2_feats.get("renames_per_second", 0.0)
        print(f"\n[2] Layer-2 Features: files_renamed={files_renamed_l2}, renames_per_second={renames_per_sec}")
        assert files_renamed_l2 >= 5, f"Expected files_renamed >= 5 in Layer 2, got {files_renamed_l2}"
        assert renames_per_sec > 0, f"Expected renames_per_second > 0, got {renames_per_sec}"

        # 3. Check REST API /api/monitoring/events
        rest_resp = client.get("/api/monitoring/events?limit=50")
        assert rest_resp.status_code == 200
        rest_data = rest_resp.get_json()
        rest_events = rest_data.get("events", [])
        rest_renamed = [e for e in rest_events if e.get("event_type") == "RENAMED" or e.get("type") == "RENAMED"]
        print(f"\n[3] REST /api/monitoring/events: Total={len(rest_events)}, RENAMED={len(rest_renamed)}")
        assert len(rest_renamed) >= 5, f"Expected at least 5 RENAMED in REST API, got {len(rest_renamed)}"

        # 4. Check Socket.IO Broadcasts
        fs_socket_events = [data for name, data in captured_socket_events if name in ("realtime_event", "filesystem_event") and (data.get("type") == "filesystem_event" or data.get("event_type") == "RENAMED")]
        renamed_socket_events = [d for d in fs_socket_events if (d.get("event", {}).get("event_type") == "RENAMED" or d.get("event_type") == "RENAMED")]
        print(f"\n[4] Socket.IO Broadcasts: Total={len(fs_socket_events)}, RENAMED={len(renamed_socket_events)}")
        assert len(renamed_socket_events) >= 5, f"Expected at least 5 RENAMED in Socket.IO emits, got {len(renamed_socket_events)}"

        # 5. Check Overview Metrics
        metrics_res = client.get("/api/monitoring/metrics")
        assert metrics_res.status_code == 200
        metrics_data = metrics_res.get_json()
        print(f"\n[5] Overview Metrics: {json.dumps(metrics_data.get('metrics', []), indent=2)}")
    finally:
        socketio.emit = original_emit
        monitor.stop()
        for f in probe_files + locked_files:
            if f.exists():
                f.unlink()

    print("\nALL 5-FILE RENAME VERIFICATION CHECKS PASSED SUCCESSFULLY!")

if __name__ == "__main__":
    test_five_file_rename_pipeline()
