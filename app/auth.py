from datetime import datetime, timedelta, timezone
import hashlib
import os
import secrets
import sqlite3
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from passlib.context import CryptContext

from app.db import get_connection

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")

SESSION_COOKIE_NAME = os.getenv("SESSION_COOKIE_NAME", "rt_session")
SESSION_TTL_HOURS = int(os.getenv("SESSION_TTL_HOURS", "72"))

def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, password_hash: str) -> bool:
    return pwd_context.verify(plain_password, password_hash)

def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

def create_session(conn: sqlite3.Connection, user_id: int) -> tuple[str,str]:
    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_token(raw_token)
    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(hours=SESSION_TTL_HOURS)).isoformat()

    with conn:
        conn.execute(
            """
            INSERT INTO sessions (token_hash, user_id, expires_at_utc, created_at_utc)
            VALUES (?, ?, ?, ?)
            """,
            (token_hash, user_id, expires_at, now.isoformat()),
        )
    return raw_token, expires_at

def delete_session(conn: sqlite3.Connection, raw_token: Optional[str]) -> None:
    if not raw_token:
        return
    with conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash_token(raw_token),))

def get_current_user(request: Request) -> sqlite3.Row:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )

    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT u.id, u.email, u.daily_page_goal, s.expires_at_utc
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (_hash_token(raw_token),),
        ).fetchone()

        if row is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="INVALID or expired session",
            )

        expires_dt = datetime.fromisoformat(row["expires_at_utc"])
        if expires_dt <= datetime.now(timezone.utc):
            with conn:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash_token(raw_token),))
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Session expired",
                )

        return row
    finally:
        conn.close()

def require_user(user: sqlite3.Row = Depends(get_current_user)) -> sqlite3.Row:
    return user