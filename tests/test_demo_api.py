import sys
import os
import pytest

# Ensure root workspace is in python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.app import create_app

@pytest.fixture
def client():
    app = create_app()
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

def test_health_endpoint(client):
    response = client.get('/api/health')
    assert response.status_code == 200
    data = response.get_json()
    assert data['status'] == 'ok'

def test_monitoring_state(client):
    response = client.get('/api/monitoring/state')
    assert response.status_code == 200
    data = response.get_json()
    assert 'status' in data or 'active' in data

def test_monitoring_events(client):
    response = client.get('/api/monitoring/events?limit=2')
    assert response.status_code == 200
    data = response.get_json()
    assert 'events' in data
    assert isinstance(data['events'], list)

def test_monitoring_metrics(client):
    response = client.get('/api/monitoring/metrics')
    assert response.status_code == 200
    data = response.get_json()
    assert 'metrics' in data or 'status' in data

def test_monitoring_locations(client):
    response = client.get('/api/monitoring/locations')
    assert response.status_code == 200
    data = response.get_json()
    assert 'locations' in data or 'monitored_directories' in data

def test_predictions_latest(client):
    response = client.get('/api/predictions/latest')
    assert response.status_code == 200
    data = response.get_json()
    assert 'prediction' in data or 'classification' in data or 'status' in data

def test_reports_list(client):
    response = client.get('/api/reports')
    assert response.status_code in (200, 503)

def test_report_detail(client):
    response = client.get('/api/reports/rpt-2026-001')
    assert response.status_code in (200, 404, 503)

def test_auth_endpoints(client):
    login_resp = client.post('/api/auth/login', json={'username': 'admin', 'password': 'password'})
    assert login_resp.status_code == 200
    login_data = login_resp.get_json()
    assert login_data['authenticated'] is True
    token = login_data.get('token', 'demo-jwt-stub-token')

    me_resp = client.get('/api/auth/me', headers={'Authorization': f'Bearer {token}'})
    assert me_resp.status_code == 200
    me_data = me_resp.get_json()
    assert me_data['authenticated'] is True

    logout_resp = client.post('/api/auth/logout')
    assert logout_resp.status_code == 200
    logout_data = logout_resp.get_json()
    assert logout_data['authenticated'] is False

