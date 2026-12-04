import os
import sys
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app import create_app
from backend.routes.auth_routes import generate_jwt_token, decode_jwt_token


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


def test_jwt_token_generation_and_decoding():
    """Verify JWT token encoding and decoding."""
    token = generate_jwt_token(user_id=42, email="analyst@ransomguard.ai", role="analyst")
    assert isinstance(token, str)
    assert len(token) > 20

    payload = decode_jwt_token(token)
    assert payload is not None
    assert payload["user_id"] == 42
    assert payload["email"] == "analyst@ransomguard.ai"
    assert payload["role"] == "analyst"


def test_invalid_jwt_token():
    """Verify invalid token returns None."""
    assert decode_jwt_token("invalid.jwt.token") is None


def test_register_missing_fields(client):
    """Verify register fails when required fields are missing."""
    resp = client.post("/api/auth/register", json={})
    assert resp.status_code == 400
    assert "error" in resp.get_json()

    resp_no_email = client.post(
        "/api/auth/register",
        json={"name": "Test User", "password": "Password123!"}
    )
    assert resp_no_email.status_code == 400

    resp_short_pw = client.post(
        "/api/auth/register",
        json={"name": "Test User", "email": "test@example.com", "password": "123"}
    )
    assert resp_short_pw.status_code == 400


def test_register_demo_fallback(client):
    """Verify registration succeeds in demo mode when MySQL is disconnected."""
    payload = {
        "name": "Security Analyst",
        "email": "analyst@company.com",
        "password": "SecurePassword123!"
    }
    resp = client.post("/api/auth/register", json=payload)
    assert resp.status_code == 201
    data = resp.get_json()
    assert data["authenticated"] is True
    assert "token" in data
    assert data["user"]["email"] == "analyst@company.com"
    assert "password" not in data["user"]
    assert "password_hash" not in data["user"]


def test_login_missing_credentials(client):
    """Verify login fails when email or password is missing."""
    resp = client.post("/api/auth/login", json={})
    assert resp.status_code == 400
    assert "error" in resp.get_json()


def test_login_demo_fallback(client):
    """Verify login succeeds with demo fallback or demo credentials."""
    resp = client.post(
        "/api/auth/login",
        json={"username": "demo_user", "password": "ransomguard"}
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["authenticated"] is True
    assert "token" in data or "user" in data


def test_auth_me_unauthenticated(client):
    """Verify /api/auth/me returns 401 without token."""
    resp = client.get("/api/auth/me")
    assert resp.status_code == 401
    data = resp.get_json()
    assert data["authenticated"] is False


def test_auth_me_authenticated(client):
    """Verify /api/auth/me returns user object with valid JWT bearer token."""
    token = generate_jwt_token(user_id=101, email="lead@security.io", role="admin")
    headers = {"Authorization": f"Bearer {token}"}
    resp = client.get("/api/auth/me", headers=headers)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["authenticated"] is True
    assert data["user"]["email"] == "lead@security.io"
    assert data["user"]["role"] == "admin"


def test_logout(client):
    """Verify logout endpoint invalidates authentication state."""
    resp = client.post("/api/auth/logout")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["authenticated"] is False
    assert "Logged out" in data.get("message", "")
