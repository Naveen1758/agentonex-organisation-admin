"""PostgreSQL connection factory, idempotent SQL migration runner, and RLS transaction scope."""
from __future__ import annotations

import os
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sqlalchemy import Connection, Engine, create_engine, text
from sqlalchemy.engine import make_url

MIGRATIONS_DIR = Path(__file__).resolve().parents[3] / "migrations"
DEFAULT_ADMIN_DB_URL = "postgresql+psycopg://agento:password@localhost:5432/agentonex_platform_admin"
DEFAULT_APP_DB_URL = "postgresql+psycopg://agx_app_user:agx_app_secret@localhost:5432/agentonex_platform_admin"


def split_sql_statements(sql_text: str) -> list[str]:
    """Split SQL text into executable statements while preserving $$...$$ blocks and string literals."""
    statements: list[str] = []
    buf: list[str] = []
    in_single_quote = False
    in_dollar_quote = False
    i = 0
    n = len(sql_text)

    while i < n:
        ch = sql_text[i]
        nxt = sql_text[i + 1] if i + 1 < n else ""

        # Skip single-line SQL comments when not inside quotes
        if not in_single_quote and not in_dollar_quote and ch == "-" and nxt == "-":
            while i < n and sql_text[i] != "\n":
                i += 1
            continue

        if not in_single_quote and ch == "$" and nxt == "$":
            in_dollar_quote = not in_dollar_quote
            buf.append("$$")
            i += 2
            continue

        if not in_dollar_quote and ch == "'":
            buf.append(ch)
            if in_single_quote and nxt == "'":
                buf.append("'")
                i += 2
                continue
            in_single_quote = not in_single_quote
            i += 1
            continue

        if ch == ";" and not in_single_quote and not in_dollar_quote:
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf = []
            i += 1
            continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


def ensure_database_exists(admin_db_url: str = DEFAULT_ADMIN_DB_URL) -> None:
    """Create the target database if it does not yet exist on the Postgres server."""
    url = make_url(admin_db_url)
    target_db = url.database
    if not target_db:
        raise ValueError("Database URL must include a database name.")

    maint_url = url.set(database="postgres")
    maint_engine = create_engine(maint_url, isolation_level="AUTOCOMMIT", pool_pre_ping=True)
    try:
        with maint_engine.connect() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :db_name"),
                {"db_name": target_db},
            ).scalar()
            if not exists:
                safe_ident = target_db.replace('"', '""')
                conn.execute(text(f'CREATE DATABASE "{safe_ident}"'))
    finally:
        maint_engine.dispose()


def apply_migrations(
    admin_db_url: str = DEFAULT_ADMIN_DB_URL,
    migrations_dir: Path = MIGRATIONS_DIR,
) -> list[str]:
    """Ensure DB exists and execute all numbered SQL migrations idempotently."""
    ensure_database_exists(admin_db_url)
    engine = create_engine(admin_db_url, pool_pre_ping=True)
    applied: list[str] = []
    try:
        migration_files = sorted(migrations_dir.glob("*.sql"))
        with engine.begin() as conn:
            for sql_file in migration_files:
                sql_text = sql_file.read_text(encoding="utf-8")
                for stmt in split_sql_statements(sql_text):
                    conn.exec_driver_sql(stmt)
                applied.append(sql_file.name)
    finally:
        engine.dispose()
    return applied


def create_app_engine(database_url: str | None = None) -> Engine:
    """Create a pooled SQLAlchemy Engine configured for the least-privilege RLS app role."""
    url = database_url or os.getenv("PLATFORM_DATABASE_URL") or DEFAULT_APP_DB_URL
    return create_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=10)


@contextmanager
def scoped_rls_connection(
    engine: Engine,
    role: str,
    tenant_id: str | None = None,
) -> Iterator[Connection]:
    """Open a transaction-local connection bound to app.current_role and app.current_tenant.

    Uses PostgreSQL `set_config(..., is_local=true)` so GUC scope automatically resets on
    COMMIT or ROLLBACK and can never leak across pooled HTTP requests.
    """
    if role != "SUPER_ADMIN":
        if not tenant_id:
            raise ValueError("Non-SUPER_ADMIN database access requires tenant_id.")
        uuid.UUID(tenant_id)  # Raises ValueError if malformed

    with engine.begin() as conn:
        conn.execute(
            text(
                "SELECT set_config('app.current_role', :role, true), "
                "set_config('app.current_tenant', :tenant_id, true)"
            ),
            {"role": role, "tenant_id": tenant_id or ""},
        )
        yield conn
