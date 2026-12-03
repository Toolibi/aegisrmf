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
        t = db.scalar(select(Tenant).where(Tenant.slug == SLUG))
        if t:
            _refresh_demo_dates(db, t.id)
            print("demo already seeded; demo evidence dates refreshed")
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


def _refresh_demo_dates(db, tenant_id):
    """Keep the fictional collection dates relative to today, so the public demo always shows one
    stale and one expiring export (the demo tenant only; its data is synthetic)."""
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import select

    from aegisrmf.db import bind_tenant
    from aegisrmf.models import EvidenceArtifact
    import demo
    bind_tenant(db, tenant_id)
    for art in db.scalars(select(EvidenceArtifact).where(EvidenceArtifact.tenant_id == tenant_id)):
        ago = demo.COLLECTED_DAYS_AGO.get(art.filename)
        if ago:
            art.collected_at = datetime.now(timezone.utc) - timedelta(days=ago)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parent))
    main()
