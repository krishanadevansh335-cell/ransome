import time
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.monitor import SystemMonitorService


def test_crud_operations(tmp_path):
    test_dir = tmp_path / "crud_watch"
    test_dir.mkdir(parents=True, exist_ok=True)
    probe1 = test_dir / "RG_REGRESS_PROBE.txt"
    probe2 = test_dir / "RG_REGRESS_PROBE.renamed"

    monitor = SystemMonitorService(auto_collect_evidence=False)
    try:
        monitor.start(directory=str(test_dir))
        time.sleep(0.5)

        # 1. CREATE
        print("--- 1. Testing CREATE ---")
        probe1.write_text("Hello Create")
        time.sleep(0.8)

        # 2. MODIFY
        print("--- 2. Testing MODIFY ---")
        probe1.write_text("Hello Modify with more data")
        time.sleep(0.8)

        # 3. RENAME
        print("--- 3. Testing RENAME ---")
        os.rename(str(probe1), str(probe2))
        time.sleep(0.8)

        # 4. DELETE
        print("--- 4. Testing DELETE ---")
        probe2.unlink()
        time.sleep(0.8)

        res = monitor._finalize_window()
        features = res.get("layer2", {}).get("features", {}) if res else {}
        print("\nFinalized Layer 2 Features for CRUD:")
        print("  files_created:", features.get("files_created"))
        print("  files_modified:", features.get("files_modified"))
        print("  files_deleted:", features.get("files_deleted"))
        print("  files_renamed:", features.get("files_renamed"))
        print("  events_per_second:", features.get("events_per_second"))

        assert features.get("files_created", 0) >= 1, "CREATE failed"
        assert features.get("files_modified", 0) >= 1, "MODIFY failed"
        assert features.get("files_renamed", 0) >= 1, "RENAME failed"
        assert features.get("files_deleted", 0) >= 1, "DELETE failed"
        print("\nALL CRUD REGRESSION ASSERTIONS PASSED!")
    finally:
        monitor.stop()
        for f in (probe1, probe2):
            if f.exists():
                f.unlink()
