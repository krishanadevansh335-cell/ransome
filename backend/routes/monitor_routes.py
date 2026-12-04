from flask import Blueprint, jsonify, request

try:
    from backend.monitor import monitor_service
except ImportError:
    from monitor import monitor_service

monitor_bp = Blueprint("monitor", __name__)


@monitor_bp.route("/state", methods=["GET"])
@monitor_bp.route("/status", methods=["GET"])
def get_state():
    return jsonify(monitor_service.get_status())


@monitor_bp.route("/events", methods=["GET"])
def get_events():
    limit = min(max(request.args.get("limit", default=50, type=int), 1), 200)
    return jsonify({
        "source": "live",
        "demo": False,
        "events": monitor_service.get_events(limit=limit),
    })


@monitor_bp.route("/metrics", methods=["GET"])
def get_metrics():
    return jsonify(monitor_service.get_metrics())


@monitor_bp.route("/locations", methods=["GET"])
def get_locations():
    return jsonify(monitor_service.get_locations())


@monitor_bp.route("/start", methods=["POST"])
def start_monitoring():
    data = request.get_json(silent=True) or {}
    success = monitor_service.start(directory=data.get("directory"))
    return jsonify({
        "status": "started" if success else "error",
        "active": monitor_service.is_running,
        "monitored_directory": monitor_service.monitored_directory,
        "message": "Watchdog monitoring started",
    }), 200 if success else 500


@monitor_bp.route("/stop", methods=["POST"])
def stop_monitoring():
    success = monitor_service.stop()
    return jsonify({
        "status": "stopped" if success else "error",
        "active": monitor_service.is_running,
        "message": "Watchdog monitoring stopped",
    }), 200 if success else 500


@monitor_bp.route("/settings", methods=["GET"])
def get_settings():
    return jsonify(monitor_service.get_settings())


@monitor_bp.route("/settings", methods=["POST"])
def update_settings():
    data = request.get_json(silent=True) or {}
    return jsonify(monitor_service.update_settings(data)), 200


@monitor_bp.route("/directory", methods=["POST"])
def set_monitored_directory():
    data = request.get_json(silent=True) or {}
    directory = data.get("directory")
    if not directory:
        return jsonify({
            "status": "error",
            "error": "Directory path is required.",
            "monitored_directory": monitor_service.monitored_directory,
            "active": monitor_service.is_running
        }), 400
    res = monitor_service.set_monitored_directory(directory)
    code = 200 if res.get("status") == "updated" else 400
    return jsonify(res), code

