from flask import Flask, jsonify
from flask_cors import CORS
try:
    from backend.demo_data import get_demo_health
    from backend.routes.monitor_routes import monitor_bp
    from backend.routes.prediction_routes import prediction_bp
    from backend.routes.report_routes import report_bp
    from backend.routes.auth_routes import auth_bp
    from backend.routes.demo_routes import demo_bp
    from backend.routes.detection_routes import detection_bp
    from backend.routes.evidence_routes import evidence_bp
    from backend.routes.investigation_routes import investigation_bp
    from backend.routes.runbook_routes import runbook_bp
    from backend.routes.soar_routes import soar_bp
    from backend.socket_events import socketio
except ImportError:
    from demo_data import get_demo_health
    from routes.monitor_routes import monitor_bp
    from routes.prediction_routes import prediction_bp
    from routes.report_routes import report_bp
    from routes.auth_routes import auth_bp
    from routes.demo_routes import demo_bp
    from routes.detection_routes import detection_bp
    from routes.evidence_routes import evidence_bp
    from routes.investigation_routes import investigation_bp
    from routes.runbook_routes import runbook_bp
    from routes.soar_routes import soar_bp
    from socket_events import socketio

def get_cors_origins() -> list[str]:
    import os
    raw = os.getenv(
        "ARGUS_CORS_ORIGINS",
        "http://localhost:5173,http://localhost:5174,http://127.0.0.1:5173,http://127.0.0.1:5174",
    )
    origins = [o.strip() for o in raw.split(",") if o.strip()]
    return origins or ["http://localhost:5173"]


def is_debug_enabled() -> bool:
    import os
    return os.getenv("ARGUS_DEBUG", "").lower() in ("1", "true", "yes")


def create_app():
    import os
    if os.getenv("ARGUS_REQUIRE_DB", "").lower() in ("1", "true", "yes"):
        try:
            from backend.database import verify_db_connection
        except ImportError:
            from database import verify_db_connection
        verify_db_connection()

    app = Flask(__name__)
    app.debug = is_debug_enabled()

    # Specific CORS origins (defaults to http://localhost:5173, never wildcard)
    cors_origins = get_cors_origins()
    CORS(app, resources={r"/*": {"origins": cors_origins}})

    # Health endpoint
    @app.route('/api/health', methods=['GET'])
    def health():
        return jsonify(get_demo_health())

    @app.route('/api/health', methods=['GET'])
    def root_health():
        try:
            from backend.database import verify_db_connection
            from backend.monitor import monitor_service
            from backend.predict import prediction_service
        except ImportError:
            from database import verify_db_connection
            from monitor import monitor_service
            from predict import prediction_service

        db_ok = False
        try:
            db_ok, _ = verify_db_connection()
        except Exception:
            db_ok = False

        ml_ok = bool(getattr(prediction_service, "model_loaded", True))
        return jsonify({
            "status": "ok",
            "source": "live",
            "demo": False,
            "subsystems": {
                "flask": True,
                "ml_model": ml_ok,
                "monitoring_active": bool(monitor_service.is_running),
                "mysql_reachable": db_ok,
            },
        }), 200

    # Root alias endpoint for prediction
    @app.route('/api/predict', methods=['POST'])
    def root_predict():
        from flask import request
        try:
            from backend.predict import prediction_service
        except ImportError:
            from predict import prediction_service
        features = request.get_json(silent=True) or {}
        return jsonify(prediction_service.predict(features)), 200

    # Root alias endpoint for settings
    @app.route('/api/settings', methods=['GET', 'POST'])
    def root_settings():
        from flask import request
        try:
            from backend.monitor import monitor_service
        except ImportError:
            from monitor import monitor_service
        if request.method == 'POST':
            data = request.get_json(silent=True) or {}
            return jsonify(monitor_service.update_settings(data)), 200
        return jsonify(monitor_service.get_settings()), 200

    # Directory update alias for monitoring
    @app.route('/api/directory', methods=['POST'])
    def root_directory():
        from flask import request
        try:
            from backend.monitor import monitor_service
        except ImportError:
            from monitor import monitor_service
        data = request.get_json(silent=True) or {}
        directory = data.get("directory") or data.get("path")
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

    # Native local desktop folder selection dialog helper
    @app.route('/api/browse-directory', methods=['POST', 'GET'])
    def browse_local_directory():
        try:
            import tkinter as tk
            from tkinter import filedialog
            root = tk.Tk()
            root.withdraw()
            root.attributes('-topmost', True)
            selected = filedialog.askdirectory(title="Select Protected Directory")
            root.destroy()
            if selected:
                import os
                norm_path = os.path.normpath(selected)
                return jsonify({"status": "selected", "path": norm_path, "directory": norm_path}), 200
            else:
                return jsonify({"status": "cancelled", "message": "No folder selected."}), 200
        except Exception as err:
            return jsonify({"status": "error", "error": f"Folder picker unavailable: {err}"}), 500

    # Safe diagnostic test endpoint for Windows desktop notifications
    @app.route('/api/notifications/test', methods=['POST', 'GET'])
    def test_notification():
        try:
            from backend.windows_notifications import windows_notification_service
            res = windows_notification_service.send_diagnostic_test()
            return jsonify(res), 200
        except Exception as err:
            return jsonify({"status": "error", "error": str(err)}), 500

    # Register blueprints
    app.register_blueprint(monitor_bp, url_prefix='/api/monitoring')
    app.register_blueprint(prediction_bp, url_prefix='/api/predictions')
    app.register_blueprint(report_bp, url_prefix='/api/reports')
    app.register_blueprint(auth_bp, url_prefix='/api/auth')
    app.register_blueprint(demo_bp, url_prefix='/api/demo')
    app.register_blueprint(detection_bp, url_prefix='/api/detection')
    app.register_blueprint(evidence_bp, url_prefix='/api/evidence')
    try:
        from backend.routes.chat_routes import ai_chat_bp
    except ImportError:
        from routes.chat_routes import ai_chat_bp
    app.register_blueprint(ai_chat_bp, url_prefix='/api')
    app.register_blueprint(investigation_bp, url_prefix='/api')
    app.register_blueprint(runbook_bp, url_prefix='/api')
    app.register_blueprint(soar_bp, url_prefix='/api')
    try:
        from backend.routes.lan_routes import lan_bp
    except ImportError:
        from routes.lan_routes import lan_bp
    app.register_blueprint(lan_bp, url_prefix='/api')

    # Initialize SocketIO with restricted CORS origins
    socketio.init_app(app, cors_allowed_origins=cors_origins)

    @app.route('/api/tickets/stream', methods=['GET'])
    def tickets_stream():
        import json
        import time
        from flask import Response, stream_with_context

        def _fetch_tickets():
            try:
                from backend.supabase_client import is_supabase_configured, get_supabase_client
                if is_supabase_configured():
                    client = get_supabase_client()
                    resp = client.table("tickets").select("*").order("id", desc=True).limit(50).execute()
                    if isinstance(resp.data, list):
                        return [
                            {
                                "id": str(row.get("ticket_number") or f"TKT-{row.get('id')}"),
                                "title": str(row.get("title") or "Untitled Ticket"),
                                "source": str(row.get("source") or row.get("host") or "supabase"),
                                "description": str(row.get("description") or ""),
                                "received": str(row.get("created_at") or row.get("first_seen") or ""),
                                "category": str(row.get("classification") or "RANSOMWARE"),
                                "severity": str(row.get("severity") or "HIGH"),
                                "status": str(row.get("status") or "OPEN"),
                                "note": str(row.get("resolution_notes") or ""),
                            }
                            for row in resp.data
                        ]
            except Exception:
                pass
            try:
                from backend.incident_manager import incident_manager
                return incident_manager.list_incidents(limit=50)
            except Exception:
                return []

        def _generate():
            while True:
                rows = _fetch_tickets()
                yield f"data: {json.dumps(rows, default=str)}\n\n"
                time.sleep(3)

        return Response(
            stream_with_context(_generate()),
            mimetype='text/event-stream',
            headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'},
        )

    @app.route('/api/tickets/<int:ticket_id>/transition', methods=['POST', 'OPTIONS'])
    def transition_ticket(ticket_id: int):
        from datetime import datetime, timezone
        from flask import request
        if request.method == 'OPTIONS':
            return ('', 204)
        from backend.supabase_client import is_supabase_configured, get_supabase_client

        if not is_supabase_configured():
            return jsonify({"error": "Supabase not configured"}), 503

        data = request.get_json(silent=True) or {}
        target_status = str(data.get("status") or "").strip().upper()
        notes = str(data.get("resolution_notes") or "").strip()
        actor = str(data.get("actor") or "it_desk").strip() or "it_desk"
        expected_updated_at = data.get("expected_updated_at")

        allowed_statuses = {
            "NEW",
            "SENT_TO_IT_DESK",
            "IN_PROGRESS",
            "ESCALATED",
            "RESOLVED",
            "CLOSED",
            "FALSE_POSITIVE",
        }
        if target_status and target_status not in allowed_statuses:
            return jsonify({"error": f"Invalid status '{target_status}'"}), 400

        if target_status in ("RESOLVED", "FALSE_POSITIVE") and not notes:
            return jsonify({"error": f"Mandatory notes required for {target_status}"}), 400

        client = get_supabase_client()
        existing = client.table("tickets").select("*").eq("id", ticket_id).limit(1).execute()
        if not existing.data:
            return jsonify({"error": f"Ticket {ticket_id} not found"}), 404

        current = existing.data[0]
        if expected_updated_at and current.get("updated_at") and str(current.get("updated_at")) != str(expected_updated_at):
            return jsonify({"error": "Stale update detected; refresh ticket and retry"}), 409

        now_iso = datetime.now(timezone.utc).isoformat()
        patch: dict = {
            "updated_at": now_iso,
            "last_modified_at": now_iso,
            "last_modified_by": actor,
        }
        if target_status:
            patch["status"] = target_status
            if target_status in ("RESOLVED", "CLOSED", "FALSE_POSITIVE"):
                patch["resolved_at"] = now_iso
        if notes:
            patch["resolution_notes"] = notes

        updated = client.table("tickets").update(patch).eq("id", ticket_id).execute()

        # Record corresponding ticket_events row
        event_type = f"status_{target_status.lower()}" if target_status else "analyst_note"
        client.table("ticket_events").insert({
            "ticket_id": ticket_id,
            "timestamp": now_iso,
            "event_type": event_type,
            "actor": actor,
            "detail_json": json.dumps({"status": target_status or current.get("status"), "notes": notes}),
        }).execute()

        return jsonify({"status": "ok", "ticket": (updated.data or [current])[0]}), 200

    return app

app = create_app()

if __name__ == '__main__':
    _debug = is_debug_enabled()
    socketio.run(app, host='127.0.0.1', port=5000, debug=_debug, allow_unsafe_werkzeug=_debug)
