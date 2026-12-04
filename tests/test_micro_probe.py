import time
import os
import sys
import json
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from backend.monitor import NormalizedEventHandler, SystemMonitorService
from ml_model.monitoring.behavioral_window import BehavioralWindow

test_dir = Path(r"C:\Users\aharnish\Downloads\RG_CASHCAT_TEST")
probe_txt = test_dir / "RG_RENAME_PROBE.txt"
probe_locked = test_dir / "RG_RENAME_PROBE.locked"

# Cleanup before test
for f in [probe_txt, probe_locked]:
    if f.exists():
        f.unlink()

raw_callbacks = []

class RawObserverHandler(FileSystemEventHandler):
    def on_moved(self, event):
        if not event.is_directory:
            raw_callbacks.append({
                "callback": "on_moved",
                "src_path": event.src_path,
                "dest_path": getattr(event, "dest_path", None)
            })

    def on_created(self, event):
        if not event.is_directory:
            raw_callbacks.append({
                "callback": "on_created",
                "src_path": event.src_path,
                "dest_path": None
            })

    def on_modified(self, event):
        if not event.is_directory:
            raw_callbacks.append({
                "callback": "on_modified",
                "src_path": event.src_path,
                "dest_path": None
            })

    def on_deleted(self, event):
        if not event.is_directory:
            raw_callbacks.append({
                "callback": "on_deleted",
                "src_path": event.src_path,
                "dest_path": None
            })

# Start raw observer
raw_obs = Observer()
raw_obs.schedule(RawObserverHandler(), str(test_dir), recursive=False)
raw_obs.start()

# Initialize monitor service
monitor = SystemMonitorService()
monitor.start(directory=str(test_dir))

time.sleep(0.5)

# Step 1: Create
print("--- Creating probe file ---")
probe_txt.write_text("Disposible probe file content for single rename test.")
time.sleep(0.8)

# Step 2: Rename
print("--- Renaming probe file ---")
os.rename(str(probe_txt), str(probe_locked))
time.sleep(1.0)

# Stop observer
raw_obs.stop()
raw_obs.join()

print("\n=== 1. RAW WATCHDOG CALLBACKS ===")
for idx, cb in enumerate(raw_callbacks):
    print(f"[{idx}] {cb['callback']} | src={os.path.basename(cb['src_path'])} | dest={os.path.basename(cb['dest_path']) if cb['dest_path'] else None}")

print("\n=== 2. BACKEND NORMALIZED EVENTS IN BUFFER ===")
events = list(monitor.events_buffer)
for idx, evt in enumerate(events):
    print(f"[{idx}] event_type={evt.get('event_type')} | type={evt.get('type')} | file={evt.get('file_name')} | src={evt.get('source_path') or evt.get('src_path')} | dest={evt.get('destination_path') or evt.get('dest_path')}")

print("\n=== 3. BEHAVIORAL WINDOW EVENTS & FEATURES ===")
with monitor.window_lock:
    bw = monitor.behavioral_window
    if bw:
        bw_events = list(bw.extractor.file_extractor.events)
        print("BehavioralWindow events recorded:")
        for idx, bwe in enumerate(bw_events):
            print(f"  [{idx}] type={bwe.get('event_type')} | path={os.path.basename(bwe.get('file_path'))}")

# Finalize window
res = monitor._finalize_window()
features = res.get("layer2", {}).get("features", {}) if res else {}
print("\nFinalized Layer 2 Features:")
print(f"  files_created: {features.get('files_created')}")
print(f"  files_modified: {features.get('files_modified')}")
print(f"  files_deleted: {features.get('files_deleted')}")
print(f"  files_renamed: {features.get('files_renamed')}")
print(f"  renames_per_second: {features.get('renames_per_second')}")
print(f"  rename_to_creation_ratio: {features.get('rename_to_creation_ratio')}")

monitor.stop()

# Cleanup
if probe_locked.exists():
    probe_locked.unlink()
