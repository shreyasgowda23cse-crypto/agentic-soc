import hashlib
import hmac
import os
import re
import secrets
import threading
import time

from contextlib import closing
from datetime import datetime, timedelta, timezone

from fastapi import Depends, Header, HTTPException

from backend import case_store


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

PBKDF2_ITERATIONS = 600_000
MIN_PASSWORD_LENGTH = 10
SESSION_HOURS = int(os.getenv("SESSION_HOURS", "8"))

MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 300

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,32}$")

AUTH_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    disabled      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username   TEXT NOT NULL REFERENCES users (username),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user
    ON sessions (username);
"""

_failed_logins = {}
_failed_lock = threading.Lock()


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def _now():
    return datetime.now(timezone.utc)


def init_auth_tables():
    with closing(case_store._connect()) as connection:
        connection.executescript(AUTH_SCHEMA)


def _hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# --------------------------------------------------
# PASSWORD HASHING (PBKDF2-HMAC-SHA256)
# --------------------------------------------------

def hash_password(password):
    salt = os.urandom(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS
    )

    return (
        f"pbkdf2_sha256${PBKDF2_ITERATIONS}"
        f"${salt.hex()}${digest.hex()}"
    )


def verify_password(password, stored):
    try:
        scheme, iterations, salt_hex, digest_hex = stored.split("$")

        if scheme != "pbkdf2_sha256":
            return False

        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iterations)
        )

        return hmac.compare_digest(digest.hex(), digest_hex)

    except (ValueError, TypeError):
        return False


# Used so a wrong username takes as long as a wrong password.
_DUMMY_HASH = hash_password("not-a-real-password")


# --------------------------------------------------
# USER MANAGEMENT
# --------------------------------------------------

def create_or_update_user(username, password):
    if not isinstance(username, str) or not USERNAME_PATTERN.match(username):
        raise ValueError(
            "Username must be 3-32 characters: letters, digits, "
            "dot, dash or underscore."
        )

    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
        )

    username = username.strip()
    password_hash = hash_password(password)

    with closing(case_store._connect()) as connection:
        with case_store._transaction(connection):
            exists = connection.execute(
                "SELECT 1 FROM users WHERE username = ? COLLATE NOCASE",
                (username,)
            ).fetchone()

            if exists:
                connection.execute(
                    "UPDATE users SET password_hash = ?, disabled = 0 "
                    "WHERE username = ? COLLATE NOCASE",
                    (password_hash, username)
                )
                connection.execute(
                    "DELETE FROM sessions "
                    "WHERE username = ? COLLATE NOCASE",
                    (username,)
                )
                return "updated"

            connection.execute(
                "INSERT INTO users (username, password_hash, created_at) "
                "VALUES (?, ?, ?)",
                (username, password_hash, _now().isoformat())
            )
            return "created"


# --------------------------------------------------
# LOGIN THROTTLE (in memory, per username)
# --------------------------------------------------

def _check_lockout(key):
    now = time.monotonic()

    with _failed_lock:
        recent = [
            stamp for stamp in _failed_logins.get(key, [])
            if now - stamp < LOCKOUT_SECONDS
        ]
        _failed_logins[key] = recent

        if len(recent) >= MAX_FAILED_LOGINS:
            raise HTTPException(
                status_code=429,
                detail="Too many failed attempts. Try again in 5 minutes."
            )


def _record_failure(key):
    with _failed_lock:
        _failed_logins.setdefault(key, []).append(time.monotonic())


def _clear_failures(key):
    with _failed_lock:
        _failed_logins.pop(key, None)


# --------------------------------------------------
# LOGIN, LOGOUT, TOKEN CHECK
# --------------------------------------------------

def login(username, password):
    if not isinstance(username, str) or not isinstance(password, str):
        raise HTTPException(
            status_code=400,
            detail="Username and password are required."
        )

    username = username.strip()

    if not username or not password:
        raise HTTPException(
            status_code=400,
            detail="Username and password are required."
        )

    key = username.casefold()
    _check_lockout(key)

    with closing(case_store._connect()) as connection:
        user = connection.execute(
            "SELECT username, password_hash, disabled FROM users "
            "WHERE username = ? COLLATE NOCASE",
            (username,)
        ).fetchone()

        stored_hash = user["password_hash"] if user else _DUMMY_HASH
        password_ok = verify_password(password, stored_hash)

        if not user or user["disabled"] or not password_ok:
            _record_failure(key)
            raise HTTPException(
                status_code=401,
                detail="Incorrect username or password."
            )

        _clear_failures(key)

        token = secrets.token_urlsafe(32)
        expires = _now() + timedelta(hours=SESSION_HOURS)

        with case_store._transaction(connection):
            connection.execute(
                "DELETE FROM sessions WHERE expires_at < ?",
                (_now().isoformat(),)
            )
            connection.execute(
                "INSERT INTO sessions "
                "(token_hash, username, created_at, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (
                    _hash_token(token),
                    user["username"],
                    _now().isoformat(),
                    expires.isoformat()
                )
            )

        return {
            "token": token,
            "username": user["username"],
            "expires_at": expires.isoformat()
        }


def logout(token):
    with closing(case_store._connect()) as connection:
        with case_store._transaction(connection):
            connection.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (_hash_token(token),)
            )


def _username_for_token(token):
    with closing(case_store._connect()) as connection:
        row = connection.execute(
            "SELECT s.username FROM sessions s "
            "JOIN users u ON u.username = s.username "
            "WHERE s.token_hash = ? AND s.expires_at > ? "
            "AND u.disabled = 0",
            (_hash_token(token), _now().isoformat())
        ).fetchone()

    return row["username"] if row else None


# --------------------------------------------------
# FASTAPI DEPENDENCIES
# --------------------------------------------------

def bearer_token(authorization: str = Header(default="")):
    scheme, _, token = authorization.partition(" ")

    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(
            status_code=401,
            detail="Login required.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    return token.strip()


def get_current_user(token: str = Depends(bearer_token)):
    username = _username_for_token(token)

    if username is None:
        raise HTTPException(
            status_code=401,
            detail="Session expired. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    return username