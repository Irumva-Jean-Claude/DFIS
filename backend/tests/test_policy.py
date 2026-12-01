import pytest
from .conftest import H


def test_public_and_default_policy(client, admin):
    assert client.get("/api/v1/settings/public").status_code == 200
    p = client.get("/api/v1/settings", headers=admin).json()["policy"]
    assert p["password_min_length"] == 10 and p["lock_threshold"] == 5


def test_only_admin_can_change_policy(client, users):
    r = client.put("/api/v1/settings/policy", headers=users["lead1"], json={})
    assert r.status_code == 403


def test_policy_validation(client, admin):
    p = client.get("/api/v1/settings", headers=admin).json()["policy"]
    assert client.put("/api/v1/settings/policy", headers=admin, json={**p, "password_min_length": 3}).status_code == 422
    assert client.put("/api/v1/settings/policy", headers=admin, json={**p, "lock_threshold": 1}).status_code == 422


def test_password_policy_and_lockout_apply(client, admin):
    p = client.get("/api/v1/settings", headers=admin).json()["policy"]
    new = {**p, "password_min_length": 14, "password_require_special": True, "lock_threshold": 3, "report_footer": "CONFIDENTIAL"}
    assert client.put("/api/v1/settings/policy", headers=admin, json=new).status_code == 200
    mk = lambda pw: client.post("/api/v1/users", headers=admin, json={"username": "pol1", "full_name": "P", "email": "", "role": "analyst", "password": pw})
    assert mk("Passw0rd12345").status_code == 422   # 13 chars and no special character
    assert mk("Short!1a").status_code == 422        # too short
    r = client.post("/api/v1/users", headers=admin, json={"username": "pol2", "full_name": "P", "email": "", "role": "analyst", "password": "Passw0rd!123456"})
    assert r.status_code == 201, r.text
    for _ in range(3):
        assert client.post("/api/v1/auth/login", json={"username": "pol2", "password": "wrong"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "pol2", "password": "Passw0rd!123456"}).status_code == 429
    # restore defaults so other tests are unaffected
    assert client.put("/api/v1/settings/policy", headers=admin, json=p).status_code == 200
    log = client.get("/api/v1/audit", headers=admin, params={"q": "settings_changed"}).json()["items"]
    assert any(i["meta"].get("changed") for i in log)


def test_email_test_endpoint_and_log(client, admin, users):
    # SMTP is not configured in tests -> clear, non-crashing failure
    r = client.post("/api/v1/settings/email/test", headers=admin, json={"to": "a@b.co"})
    assert r.status_code == 200 and r.json()["ok"] is False and "not configured" in r.json()["error"]
    assert client.post("/api/v1/settings/email/test", headers=admin, json={"to": "bad"}).status_code == 422
    assert client.post("/api/v1/settings/email/test", headers=users["lead1"], json={"to": "a@b.co"}).status_code == 403
    assert client.get("/api/v1/settings/email/log", headers=admin).status_code == 200
    s = client.get("/api/v1/settings", headers=admin).json()
    assert s["email_configured"] is False and s["policy"]["email_custody"] is True
