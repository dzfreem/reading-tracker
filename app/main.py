import sqlite3
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status

from app.auth import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_HOURS,
    create_session,
    delete_session,
    hash_password,
    require_user,
    utc_now_iso,
    verify_password,
)
from app.db import get_connection, init_db
from app.schemas import LoginRequest, RegisterRequest, UserResponse

app = FastAPI(title="Reading Tracker API")


@app.on_event("startup")
def on_startup() -> None:
    conn = get_connection()
    try:
        init_db(conn)
    finally:
        conn.close()

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}

@app.post("/api/auth/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, response: Response) -> UserResponse:
    email = payload.email.strip().lower()
    conn = get_connection()
    try:
        try:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO users (
                        email,
                        password_hash,
                        daily_page_goal,
                        created_at_utc)
                    """, (
                        email,
                        hash_password(payload.password), 
                        payload.daily_page_goal, 
                        utc_now_iso()
                    )
                )
                user_id = cursor.lastrowid
        except sqlite3.IntegrityError:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists",
            )

        raw_token, _ = create_session(conn, user_id)
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=raw_token,
            httponly=True,
            samesite="lax",
            max_age=SESSION_TTL_HOURS * 3600,
        )
        return UserResponse(id=user_id, email=email, daily_page_goal=payload.daily_page_goal)
    finally:
        conn.close()

@app.post("/api/auth/login", response_model=UserResponse)
def login(payload: LoginRequest, response: Response) -> UserResponse:
    email = payload.email.strip().lower()
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT id, email, password_hash, daily_page_goal FROM users WHERE email = ?",
            (email,),
        ).fetchone()

        if user is None or not verify_password(payload.password, user["password_hash"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password",
            )

        raw_token, _ = create_session(conn, user["id"])
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=raw_token,
            httponly=True,
            samesite="lax",
            max_age=SESSION_TTL_HOURS * 3600,
        )
        return UserResponse(
            id=user["id"],
            email=user["email"],
            daily_page_goal=user["daily_page_goal"],
        )
    finally:
        conn.close()

@app.post("/app/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response) -> None:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    conn = get_connection()
    try:
        delete_session(conn, raw_token)
    finally:
        conn.close()
    response.delete_cookie(SESSION_COOKIE_NAME, samesite="lax")

@app.get("/api/auth/me", response_model=UserResponse)
def me(current_user:sqlite3.Row = Depends(require_user)) -> UserResponse:
    return UserResponse(
        id=current_user["id"],
        email=current_user["email"],
        daily_page_goal=current_user["daily_page_goal"],
    )