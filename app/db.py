import sqlite3
from pathlib import Path


def get_connection(db_path: str | Path = "data/reading_tracker.sqlite") -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def init_db(conn: sqlite3.Connection) -> None:
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                daily_page_goal INTEGER NOT NULL DEFAULT 20 CHECK (daily_page_goal >= 1),
                created_at_utc TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS books (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                author TEXT NOT NULL,
                total_pages INTEGER NOT NULL CHECK (total_pages >= 1),
                pages_read INTEGER NOT NULL DEFAULT 0 CHECK (pages_read >= 0 AND pages_read <= total_pages),
                status TEXT NOT NULL DEFAULT 'reading' CHECK (status IN ('want_to_read', 'reading', 'finished')),
                created_at_utc TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_books_user_id ON books(user_id);
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reading_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                book_id INTEGER,
                log_date TEXT NOT NULL,
                UNIQUE(user_id, log_date),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (book_id) REFERENCES books(id) ON DELETE SET NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_books_user_id ON books(user_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_logs_user_date ON reading_logs(user_id, log_date)"
        )
        conn.execute(
            """
            CREATE TABLE if NOT EXISTS sessions 
                (token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at_utc TEXT NOT NULL,
                created_at_utc TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
