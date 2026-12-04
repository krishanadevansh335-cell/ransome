import os
import datetime
import logging
import jwt
from flask import Blueprint, jsonify, request

try:
    from backend.database import get_db_connection, hash_password, verify_password
    from backend.demo_data import demo_login, get_demo_auth_me, demo_logout
except ImportError:
    from database import get_db_connection, hash_password, verify_password
    from demo_data import demo_login, get_demo_auth_me, demo_logout

logger = logging.getLogger(__name__)

auth_bp = Blueprint('auth', __name__)

REGISTERED_DEMO_EMAILS = set()

SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key-change-in-production")


def generate_jwt_token(user_id: int, email: str, role: str = "analyst") -> str:
    """Generate a signed JWT token valid for 24 hours."""
    payload = {
        "user_id": user_id,
        "email": email,
        "role": role,
        "iat": datetime.datetime.now(datetime.timezone.utc),
        "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=24)
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def decode_jwt_token(token: str):
    """Decode and validate JWT token."""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return payload
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


def get_token_from_request():
    """Extract JWT token from Authorization header or request args/json."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header.split(" ")[1]
    return request.args.get("token") or (request.get_json(silent=True) or {}).get("token")


@auth_bp.route('/register', methods=['POST'])
def register():
    """Register a new user in MySQL database."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Malformed JSON request body"}), 400

    name = (data.get("name") or data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    role = data.get("role", "analyst")

    if not name:
        return jsonify({"error": "Name or username is required"}), 400
    if not email or "@" not in email:
        return jsonify({"error": "Valid email address is required"}), 400
    if not password or len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters long"}), 400

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT id FROM users WHERE LOWER(email) = %s OR LOWER(username) = %s", (email, name.lower()))
        existing_user = cursor.fetchone()
        if existing_user:
            cursor.close()
            conn.close()
            return jsonify({"error": "User with this email or username already exists"}), 400

        pw_hash = hash_password(password)
        cursor.execute(
            "INSERT INTO users (username, email, password_hash, role) VALUES (%s, %s, %s, %s)",
            (name, email, pw_hash, role)
        )
        conn.commit()
        user_id = cursor.lastrowid
        cursor.close()
        conn.close()

        token = generate_jwt_token(user_id, email, role)
        return jsonify({
            "authenticated": True,
            "message": "User registered successfully",
            "token": token,
            "user": {
                "id": user_id,
                "username": name,
                "email": email,
                "role": role
            }
        }), 201

    except (ConnectionError, Exception) as db_err:
        logger.debug(f"Database connection unavailable during register, falling back to demo: {db_err}")
        if email in REGISTERED_DEMO_EMAILS:
            return jsonify({"error": "User with this email already exists"}), 400
        REGISTERED_DEMO_EMAILS.add(email)
        token = generate_jwt_token(999, email, role)
        return jsonify({
            "source": "demo",
            "demo": True,
            "authenticated": True,
            "message": "Registered in demo mode (Database connection unavailable)",
            "token": token,
            "user": {
                "id": 999,
                "username": name,
                "email": email,
                "role": role
            }
        }), 201


@auth_bp.route('/login', methods=['POST'])
def login():
    """Authenticate user credentials and issue JWT token."""
    data = request.get_json(silent=True) or {}
    email_or_user = (data.get("email") or data.get("username") or "").strip().lower()
    password = data.get("password") or ""

    if not email_or_user or not password:
        return jsonify({"error": "Email/username and password are required"}), 400

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT id, username, email, password_hash, role FROM users WHERE LOWER(email) = %s OR LOWER(username) = %s",
            (email_or_user, email_or_user)
        )
        user = cursor.fetchone()
        cursor.close()
        conn.close()

        if not user:
            return jsonify({"error": "Invalid credentials"}), 401

        if isinstance(user, dict):
            user_id = user["id"]
            username = user["username"]
            email = user["email"]
            pw_hash = user["password_hash"]
            role = user["role"]
        else:
            user_id, username, email, pw_hash, role = user

        if not verify_password(password, pw_hash):
            return jsonify({"error": "Invalid credentials"}), 401

        token = generate_jwt_token(user_id, email, role)
        return jsonify({
            "authenticated": True,
            "message": "Login successful",
            "token": token,
            "user": {
                "id": user_id,
                "username": username,
                "email": email,
                "role": role
            }
        }), 200

    except (ConnectionError, Exception) as db_err:
        logger.debug(f"Database connection unavailable during login, falling back to demo: {db_err}")
        demo_res = demo_login(email_or_user, password)
        if "error" in demo_res:
            return jsonify(demo_res), 401
        return jsonify(demo_res), 200


@auth_bp.route('/me', methods=['GET'])
def me():
    """Return currently authenticated user from JWT token."""
    token = get_token_from_request()
    if not token:
        return jsonify({"authenticated": False, "error": "Authentication token missing"}), 401

    payload = decode_jwt_token(token)
    if not payload:
        if token == "demo-jwt-stub-token":
            return jsonify(get_demo_auth_me()), 200
        return jsonify({"authenticated": False, "error": "Invalid or expired token"}), 401

    user_id = payload.get("user_id")
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, email, role FROM users WHERE id = %s", (user_id,))
        user = cursor.fetchone()
        cursor.close()
        conn.close()

        if user:
            if isinstance(user, dict):
                u_id, u_name, u_email, u_role = user["id"], user["username"], user["email"], user["role"]
            else:
                u_id, u_name, u_email, u_role = user
            return jsonify({
                "authenticated": True,
                "user": {
                    "id": u_id,
                    "username": u_name,
                    "email": u_email,
                    "role": u_role
                }
            }), 200

    except Exception:
        pass

    return jsonify({
        "authenticated": True,
        "user": {
            "id": payload.get("user_id"),
            "email": payload.get("email"),
            "role": payload.get("role", "analyst")
        }
    }), 200


@auth_bp.route('/logout', methods=['POST'])
def logout():
    """Logout current session."""
    return jsonify({"authenticated": False, "message": "Logged out successfully"}), 200
