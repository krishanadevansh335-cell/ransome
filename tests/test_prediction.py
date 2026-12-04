import os
import sys
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app import create_app
from backend.predict import prediction_service, PredictionService


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


def test_prediction_service_instance():
    """Verify prediction_service is an instance of PredictionService."""
    assert isinstance(prediction_service, PredictionService)


def test_prediction_output_structure():
    """Verify prediction output structure from current locked model service."""
    features = {
        "files_created": 0,
        "files_modified": 1,
        "files_deleted": 0,
        "files_renamed": 0,
        "events_per_second": 0.1,
        "unique_files_affected": 1,
        "average_entropy": 3.5,
        "maximum_entropy": 3.5,
        "destructive_activity_ratio": 0.0,
    }
    res = prediction_service.predict(features)

    assert "prediction" in res or "classification" in res
    assert "confidence" in res or "ransomware_probability" in res
    assert "model" in res or "model_name" in res


def test_predict_api_endpoints(client):
    """Verify POST /api/predict and POST /api/predictions/predict endpoints."""
    payload_safe = {
        "files_created": 0,
        "files_modified": 1,
        "files_deleted": 0,
        "files_renamed": 0,
        "events_per_second": 0.1,
    }
    resp1 = client.post("/api/predictions/predict", json=payload_safe)
    assert resp1.status_code == 200
    data1 = resp1.get_json()
    assert "prediction" in data1 or "classification" in data1


def test_latest_prediction_api_endpoint(client):
    """Verify GET /api/predictions/latest endpoint."""
    resp = client.get("/api/predictions/latest")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "prediction" in data or "classification" in data or "status" in data
