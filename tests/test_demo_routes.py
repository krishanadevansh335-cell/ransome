import pytest
import time
from backend.app import create_app

@pytest.fixture
def client():
    app = create_app()
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

def test_demo_status_endpoint(client):
    res = client.get('/api/demo/status')
    assert res.status_code == 200
    data = res.get_json()
    assert data.get('demo') is True
    assert 'running' in data
    assert data.get('model') == 'DEMO'
    assert data.get('model_version') == 'DEMO-1.0'

def test_demo_run_and_reset(client):
    # Trigger demo start
    start_res = client.post('/api/demo/run')
    assert start_res.status_code == 200
    start_data = start_res.get_json()
    assert start_data.get('status') in ('started', 'running')

    # Verify status
    status_res = client.get('/api/demo/status')
    assert status_res.status_code == 200

    # Reset demo
    reset_res = client.post('/api/demo/reset')
    assert reset_res.status_code == 200
    reset_data = reset_res.get_json()
    assert reset_data.get('status') == 'reset'
