import sqlite3
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status, Path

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
from app.schemas import BookCreate, BookResponse, BookUpdate, LoginRequest, RegisterRequest, UserResponse

app = FastAPI(title="Reading Tracker API")

def _get_owned_book(conn: sqlite3.Connection, book_id: int, user_id: int) -> sqlite3.Row:
    book = conn.execute(
        "SELECT * FROM books WHERE id = ?",
        (book_id,),
    ).fetchone()
    if book is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Book not found")
    if book["user_id"] != user_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized for this book")
    return book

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
                        VALUES (?, ?, ?, ?)
                    """, (
                        email,
                        hash_password(payload.password), 
                        payload.daily_page_goal, 
                        utc_now_iso(),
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
            path="/",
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
            path="/",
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
    response.delete_cookie(SESSION_COOKIE_NAME, path="/", samesite="lax")

@app.get("/api/auth/me", response_model=UserResponse)
def me(current_user:sqlite3.Row = Depends(require_user)) -> UserResponse:
    return UserResponse(
        id=current_user["id"],
        email=current_user["email"],
        daily_page_goal=current_user["daily_page_goal"],
    )

@app.post("/api/books", response_model=BookResponse, status_code=status.HTTP_201_CREATED)
def create_book(
    payload: BookCreate,
    current_user: sqlite3.Row = Depends(require_user),
) -> BookResponse:
    created_at = utc_now_iso()
    conn = get_connection()
    try:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO books (user_id, title, author, total_pages, pages_read, status, created_at_utc)
                VALUES (?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    current_user["id"],
                    payload.title.strip(),
                    payload.author.strip(),
                    payload.total_pages,
                    payload.status,
                    created_at,
                ),
            )
            book_id = cursor.lastrowid
        row = conn.execute("SELECT * FROM books WHERE id = ?", (book_id,)).fetchone()
        return BookResponse(**dict(row))
    finally:
        conn.close()

@app.get("/api/books", response_model=list[BookResponse])
def list_books(current_user: sqlite3.Row = Depends(require_user)) -> list[BookResponse]:
    conn = get_connection()
    try: 
        rows = conn.execute(
            "SELECT * FROM books WHERE user_id = ? ORDER BY id DESC",
            (current_user["id"],),
        ).fetchall()
        return [BookResponse(**dict(r)) for r in rows]
    finally:
        conn.close()

@app.patch("/api/books/{book_id}", response_model=BookResponse)
def update_book(
    payload: BookUpdate,
    book_id: int = Path(ge=1),
    current_user: sqlite3.Row = Depends(require_user),
) -> BookResponse:
    conn = get_connection()
    try:
        book = _get_owned_book(conn, book_id, current_user["id"])
        new_title = payload.title.strip() if payload.title is not None else book["title"]
        new_author = payload.author.strip() if payload.author is not None else book["author"]
        new_total = payload.total_pages if payload.total_pages is not None else book["total_pages"]
        new_pages = payload.pages_read if payload. pages_read is not None else book["pages_read"]
        new_status = payload.status if payload.status is not None else book["status"]

        if new_pages > new_total:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="pages_read cannot exceed total_pages",
            )
        if new_pages == new_total and payload.status is None:
            new_status = "finished"

        with conn:
            conn.execute(
                """
                UPDATE books
                SET title = ?, author = ?, total_pages = ?, pages_read = ?, status = ?
                WHERE id = ?
                """, 
                (new_title, new_author, new_total, new_pages, new_status, book_id),
            )
        row = conn.execute("SELECT * FROM books WHERE id = ?", (book_id,)).fetchone()
        return BookResponse(**dict(row))
    finally:
        conn.close()

@app.delete("/api/books/{book_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_book(
    book_id: int = Path(ge=1),
    current_user: sqlite3.Row = Depends(require_user),
) -> None:
    conn = get_connection()
    try:
        _get_owned_book(conn, book_id, current_user["id"])
        with conn:
            conn.execute("DELETE FROM books WHERE id = ?", (book_id,))
    finally:
        conn.close()
