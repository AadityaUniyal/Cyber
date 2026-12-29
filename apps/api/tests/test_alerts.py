from collections.abc import Callable

from fastapi.testclient import TestClient

SCAN = "/api/v1/scans"


def test_advisory_blocks_scan_and_appears_everywhere(
    client: TestClient, flag_advisory: Callable[[str, str, str], None]
) -> None:
    body = {"packages": [{"name": "evil", "version": "1.0.0"}], "repository": "acme/app"}
    scan = client.post(SCAN, json=body).json()
    assert scan["verdict"] == "pending"
    flag_advisory("evil", "1.0.0", "MAL-2026-9")

    again = client.get(f"{SCAN}/{scan['id']}").json()
    assert again["verdict"] == "block"
    assert again["items"][0]["reason"] == "known malicious: MAL-2026-9"

    package = client.get("/api/v1/packages/npm/evil/1.0.0").json()
    assert [a["id"] for a in package["advisories"]] == ["MAL-2026-9"]

    (alert,) = client.get("/api/v1/alerts").json()
    assert (alert["advisory"], alert["name"], alert["version"]) == ("MAL-2026-9", "evil", "1.0.0")
    assert alert["repositories"] == ["acme/app"]
    assert alert["last_scan_id"] == scan["id"]


def test_no_alerts_without_advisories(client: TestClient) -> None:
    client.post(SCAN, json={"packages": [{"name": "good", "version": "1.0.0"}]})
    assert client.get("/api/v1/alerts").json() == []
