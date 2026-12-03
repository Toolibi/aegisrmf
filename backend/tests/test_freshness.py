"""Evidence freshness: stale exports are flagged, and MET results resting only on them are called out."""
from datetime import datetime, timedelta, timezone

from conftest import FIX, H

from aegisrmf.evidence import freshness

NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)
SYN = FIX / "synthetic"


def test_states_and_default_windows():
    a = freshness.assess("configuration", NOW - timedelta(days=30), None, NOW)
    assert a["state"] == "CURRENT" and a["age_days"] == 30 and a["window"].startswith("default 90")
    assert freshness.assess("configuration", NOW - timedelta(days=80), None, NOW)["state"] == "EXPIRING_SOON"
    assert freshness.assess("configuration", NOW - timedelta(days=91), None, NOW)["state"] == "STALE"
    assert freshness.assess("log_export", NOW - timedelta(days=31), None, NOW)["state"] == "STALE"
    assert freshness.assess("policy", NOW - timedelta(days=200), None, NOW)["state"] == "CURRENT"
    explicit = freshness.assess("policy", NOW - timedelta(days=10), NOW - timedelta(days=1), NOW)
    assert explicit["state"] == "STALE" and explicit["window"] == "explicit"
    # naive datetimes (SQLite) are treated as UTC rather than crashing
    assert freshness.assess("configuration", (NOW - timedelta(days=1)).replace(tzinfo=None), None, NOW)["state"] == "CURRENT"


def test_window_override_by_env(monkeypatch):
    monkeypatch.setenv("AEGIS_EVIDENCE_MAX_AGE_CONFIGURATION", "30")
    assert freshness.assess("configuration", NOW - timedelta(days=31), None, NOW)["state"] == "STALE"


def _setup(client, k):
    s = client.post("/v1/systems", headers=H(k), json={"name": "enclave"}).json()
    a = client.post("/v1/assessments", headers=H(k), json={"system_id": s["id"]}).json()
    return s, a


def test_upload_dates_validation_and_report(client, tenant):
    k, _ = tenant("fresh")
    s, a = _setup(client, k)
    url = f"/v1/systems/{s['id']}/evidence"
    old = (datetime.now(timezone.utc) - timedelta(days=120)).date().isoformat()
    ca = client.post(url, headers=H(k), data={"collected_at": old},
                     files={"file": ("entra_conditional_access_export.json",
                                     (SYN / "entra_conditional_access_export.json").read_bytes())})
    assert ca.status_code == 201, ca.text
    assert ca.json()["evidence_kind"] == "configuration" and ca.json()["freshness"]["state"] == "STALE"
    pol = client.post(url, headers=H(k), files={"file": ("access_control_policy.txt",
                                                         (SYN / "access_control_policy.txt").read_bytes())})
    assert pol.json()["freshness"]["state"] == "CURRENT"
    soon = client.post(url, headers=H(k), data={"max_age_days": "7"},
                       files={"file": ("defender_endpoint_status.csv", (SYN / "defender_endpoint_status.csv").read_bytes())})
    assert soon.json()["freshness"]["state"] == "EXPIRING_SOON" and soon.json()["freshness"]["window"] == "explicit"

    future = (datetime.now(timezone.utc) + timedelta(days=5)).date().isoformat()
    for data in ({"collected_at": future}, {"collected_at": "last tuesday"}, {"max_age_days": "0"}):
        r = client.post(url, headers=H(k), data=data, files={"file": ("x.txt", b"some text " + str(data).encode())})
        assert r.status_code == 422, data

    listed = client.get(url, headers=H(k)).json()
    assert {e["filename"]: e["freshness"]["state"] for e in listed}["entra_conditional_access_export.json"] == "STALE"

    # record a MET result that rests only on the stale Conditional Access export
    client.post(f"/v1/assessments/{a['id']}/analyze", headers=H(k))
    links = client.get(f"/v1/assessments/{a['id']}/evidence-links", headers=H(k)).json()
    ca_link = next(l for l in links if l["artifact_id"] == ca.json()["id"])
    client.post(f"/v1/evidence-links/{ca_link['id']}/review", headers=H(k), json={"decision": "ACCEPTED"})
    r = client.put(f"/v1/assessments/{a['id']}/objectives/{ca_link['objective_id']}", headers=H(k),
                   json={"status": "MET", "rationale": "CA export shows MFA required", "methods": ["examine"],
                         "evidence_link_ids": [ca_link["id"]]})
    assert r.status_code == 200, r.text

    rep = client.get(f"/v1/assessments/{a['id']}/evidence-freshness", headers=H(k)).json()
    assert rep["counts"] == {"CURRENT": 1, "EXPIRING_SOON": 1, "STALE": 1}
    assert rep["met_objectives_at_risk"] == [{"objective_id": ca_link["objective_id"],
                                              "stale_artifacts": ["entra_conditional_access_export.json"]}]
    ca_row = next(x for x in rep["artifacts"] if x["filename"].startswith("entra"))
    assert ca_link["objective_id"] in ca_row["objectives"] and ca_row["age_days"] >= 119

    # looking back in time: on the day it was collected, nothing was stale
    past = client.get(f"/v1/assessments/{a['id']}/evidence-freshness?as_of={old}T12:00:00Z", headers=H(k)).json()
    assert past["counts"]["STALE"] == 0 and past["met_objectives_at_risk"] == []

    # another tenant can't see it
    other, _ = tenant("fresh-other")
    assert client.get(f"/v1/assessments/{a['id']}/evidence-freshness", headers=H(other)).status_code == 404
