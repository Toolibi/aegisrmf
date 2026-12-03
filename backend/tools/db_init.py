"""Container start-up DB step: run migrations as the admin, create the non-superuser app role
(so PostgreSQL row-level security applies to the app), and grant it least privilege.

Env: AEGIS_MIGRATION_DATABASE_URL (admin), AEGIS_APP_DB_USER, AEGIS_APP_DB_PASSWORD. No-op if unset."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    url = os.getenv("AEGIS_MIGRATION_DATABASE_URL")
    if not url:
        print("db_init: no migration URL, skipping")
        return
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text
    os.environ["AEGIS_DATABASE_URL"] = url
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    command.upgrade(cfg, "head")
    user, pw = os.environ["AEGIS_APP_DB_USER"], os.environ["AEGIS_APP_DB_PASSWORD"]
    if not user.isidentifier():
        raise SystemExit("bad app user name")
    eng = create_engine(url, isolation_level="AUTOCOMMIT")
    with eng.connect() as c:
        exists = c.execute(text("SELECT 1 FROM pg_roles WHERE rolname=:u"), {"u": user}).scalar()
        from psycopg import sql  # DDL can't take bind parameters; compose a safely quoted literal
        if exists:
            # Managed PostgreSQL admins (e.g. Azure Flexible Server) aren't superusers and may not touch the
            # SUPERUSER/BYPASSRLS attributes, so on re-runs only rotate the password, then verify the attributes.
            stmt = sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(user), sql.Literal(pw))
        else:
            stmt = sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD {}").format(sql.Identifier(user), sql.Literal(pw))
        raw = c.connection.dbapi_connection
        with raw.cursor() as cur:
            cur.execute(stmt)
        su, bypass = c.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=:u"), {"u": user}).one()
        if su or bypass:
            raise SystemExit(f"app role {user} can bypass row-level security (superuser={su}, bypassrls={bypass}); refusing to start")
        c.execute(text(f"GRANT USAGE ON SCHEMA public TO {user}"))
        c.execute(text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {user}"))
        c.execute(text(f"REVOKE UPDATE, DELETE ON audit_events FROM {user}"))
    del os.environ["AEGIS_DATABASE_URL"]
    print("db_init: migrations applied, app role ready")


if __name__ == "__main__":
    sys.exit(main())
