"""Seed the public read-only demo (idempotent). Runs at container start.

Env: AEGIS_DATABASE_URL, AEGIS_DEMO_VIEWER_KEY (aeg_<prefix>_<secret>), plus the normal settings.
Creates the fictional "Northwind Precision Machining" tenant through the real API (so every
row passes the same validation, audit and RLS paths), then registers a viewer-only key.
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
SLUG = "northwind-demo"


def main():
    key = os.environ["AEGIS_DEMO_VIEWER_KEY"]
    os.environ.setdefault("AEGIS_BOOTSTRAP_TOKEN", os.urandom(16).hex())
    from sqlalchemy import select

    from aegisrmf.db import session_scope
    from aegisrmf.models import Tenant, User
    with session_scope() as db:
        if db.scalar(select(Tenant).where(Tenant.slug == SLUG)):
            print("demo already seeded")
            return
    import demo  # tools/demo.py, same flow used in tests and recordings
    demo.SLUG = SLUG
    demo.seed_into_configured_db()
    from aegisrmf.security.auth import install_known_key
    with session_scope() as db:
        t = db.scalar(select(Tenant).where(Tenant.slug == SLUG))
        viewer = User(tenant_id=t.id, email="public-viewer@demo.example", display_name="Public demo (read-only)", role="viewer")
        db.add(viewer)
        db.flush()
        install_known_key(db, viewer, key, {"read"}, label="public read-only demo")
    print("demo seeded; viewer key installed")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parent))
    main()
