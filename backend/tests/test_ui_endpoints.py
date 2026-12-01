"""Smoke test: every list/read endpoint the web UI calls on page load must answer 200."""
import pytest

PAGES = ["/dashboard", "/dashboard?range=7", "/dashboard?range=30", "/dashboard?range=month",
         "/auth/me", "/auth/mfa/status", "/cases?size=5", "/cases?size=100", "/evidence", "/reports",
         "/users", "/users/directory", "/settings", "/audit", "/audit/verify"]


@pytest.mark.parametrize("path", PAGES)
def test_page_endpoint_ok(client, admin, path):
    r = client.get("/api/v1" + path, headers=admin)
    assert r.status_code == 200, f"{path}: {r.status_code} {r.text[:200]}"


@pytest.mark.parametrize("role", ["lead1", "rev1", "ana1"])
@pytest.mark.parametrize("path", ["/dashboard", "/cases?size=5", "/evidence", "/reports", "/auth/mfa/status"])
def test_page_endpoint_ok_other_roles(client, users, role, path):
    r = client.get("/api/v1" + path, headers=users[role])
    assert r.status_code == 200, f"{role} {path}: {r.status_code} {r.text[:200]}"


def test_mfa_setup_flow(client, users):
    h = users["lead2"]
    assert client.get("/api/v1/auth/mfa/status", headers=h).json() == {"mfa_enabled": False}
    r = client.post("/api/v1/auth/mfa/setup", headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["secret"] and r.json()["qr_png_base64"]
