"""POST /scans runs the real scanners on the target and maintains the finding lifecycle."""
import shutil

import pytest

ALL = all(shutil.which(b) for b in ("semgrep", "gitleaks", "trivy", "checkov"))


def test_scan_request_validation(client):
    assert client.post("/scans", json={"target": "../", "actor": "t"}).status_code == 400
    assert client.post("/scans", json={"target": "backend/../../", "actor": "t"}).status_code == 400
    assert client.post("/scans", json={"scanners": ["nmap"], "actor": "t"}).status_code == 400
    assert client.post("/scans", json={"target": "README.md", "actor": "t"}).status_code == 400
    assert client.post("/scans", json={"actor": "<script>"}).status_code == 400


@pytest.mark.skipif(not ALL, reason="all four scanners must be installed")
def test_full_scan_is_idempotent_and_tracks_lifecycle(client, db):
    first = client.post("/scans", json={"actor": "tester"})
    assert first.status_code == 201, first.text
    body = first.json()
    assert body["status"] == "completed" and body["error"] is None
    assert body["by_scanner"]["Semgrep"] == 8 and body["by_scanner"]["Gitleaks"] == 1
    assert body["by_scanner"]["Checkov"] >= 13 and body["by_scanner"]["Trivy"] >= 7   # see test_end_to_end
    assert body["created"] == body["total"]

    second = client.post("/scans", json={"actor": "tester"}).json()
    assert second["created"] == 0 and second["resolved_ids"] == []

    # A finding the scanners no longer report becomes RESOLVED; it reopens if reported again.
    from database import Finding
    ghost = db.get(Finding, client.get("/findings", params={"scanner": "Semgrep"}).json()[0]["id"])
    ghost.id_backup = ghost.id
    db.execute(Finding.__table__.update().where(Finding.id == ghost.id).values(id="ghost-finding"))
    db.commit()
    third = client.post("/scans", json={"scanners": ["semgrep"], "actor": "tester"}).json()
    assert "ghost-finding" in third["resolved_ids"] and third["created"] == 1
    assert client.get("/findings/ghost-finding").json()["status"] == "RESOLVED"
    assert [s["id"] for s in client.get("/scans").json()] == [3, 2, 1]
    assert client.get("/stats").json()["by_status"]["RESOLVED"] == 1
