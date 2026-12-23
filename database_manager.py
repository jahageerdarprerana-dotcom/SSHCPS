import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "sshcps.db"


class ManagedConnection(sqlite3.Connection):

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(
                exc_type, exc_value, traceback
            )
        finally:
            self.close()


def connect(database=DB_PATH, *args, **kwargs):
    kwargs.setdefault("timeout", 30)
    kwargs.setdefault("factory", ManagedConnection)

    conn = sqlite3.connect(database, *args, **kwargs)

    try:
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn
    except Exception:
        conn.close()
        raise


if __name__ == "__main__":
    with connect() as conn:
        print("Database:", DB_PATH)
        print("Journal mode:",
              conn.execute("PRAGMA journal_mode").fetchone()[0])
        print("Busy timeout:",
              conn.execute("PRAGMA busy_timeout").fetchone()[0])
        print("SUCCESS: Database manager ready.")
