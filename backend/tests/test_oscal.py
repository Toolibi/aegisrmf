"""OSCAL exports must parse back into compliance-trestle's OSCAL models (schema-level validation)."""
import pytest
from conftest import H

trestle = pytest.importorskip("trestle")
from trestle.oscal.assessment_results import AssessmentResults  # noqa: E402
from trestle.oscal.poam import PlanOfActionAndMilestones  # noqa: E402


def test_oscal_exports_validate_and_are_truthful(client, tenant):
    k, _ = tenant("oscal")
    s = client.post("/v1/systems", headers=H(k), json={"name": "enclave"}).json()
    a = client.post("/v1/assessments", headers=H(k), json={"system_id": s["id"]}).json()
    from conftest import FIX
    client.post(f"/v1/systems/{s['id']}/evidence", headers=H(k),
                files={"file": ("ac.txt", (FIX / "synthetic" / "access_control_policy.txt").read_bytes())})
    client.post(f"/v1/assessments/{a['id']}/analyze", headers=H(k))
    link = client.get(f"/v1/assessments/{a['id']}/evidence-links", headers=H(k)).json()[0]
    client.post(f"/v1/evidence-links/{link['id']}/review", headers=H(k), json={"decision": "ACCEPTED"})
    client.put(f"/v1/assessments/{a['id']}/objectives/{link['objective_id']}", headers=H(k),
               json={"status": "MET", "rationale": "ok", "evidence_link_ids": [link["id"]]})
    client.put(f"/v1/assessments/{a['id']}/objectives/3.1.3[a]", headers=H(k), json={"status": "NOT_MET", "rationale": "no"})
    client.post(f"/v1/assessments/{a['id']}/poams/generate", headers=H(k))

    ar = client.get(f"/v1/assessments/{a['id']}/oscal?model=assessment-results", headers=H(k)).json()
    model = AssessmentResults(**ar["assessment-results"])
    res = model.results[0]
    assert len(res.findings) == 320 and len(res.observations) == 1
    states = {f.target.target_id: (f.target.status.state.value if f.target.status else None) for f in res.findings}
    from aegisrmf.services.oscal import oscal_objective_id as oid
    assert states[oid("3.1.3[a]")] == "not-satisfied"
    assert states[oid(link["objective_id"])] == "satisfied"
    assert sum(v is None for v in states.values()) == 318  # undetermined objectives are never shown as satisfied
    again = client.get(f"/v1/assessments/{a['id']}/oscal?model=assessment-results", headers=H(k)).json()
    assert [f["uuid"] for f in again["assessment-results"]["results"][0]["findings"]] == [f.uuid for f in res.findings]

    pm = client.get(f"/v1/assessments/{a['id']}/oscal?model=poam", headers=H(k)).json()
    p = PlanOfActionAndMilestones(**pm["plan-of-action-and-milestones"])
    assert len(p.poam_items) == 1 and "3.1.3" in p.poam_items[0].title
    assert client.get(f"/v1/assessments/{a['id']}/oscal?model=ssp", headers=H(k)).status_code == 422
