import calendar
from datetime import date
import pytest


@pytest.mark.parametrize("rng,expected", [
    (None, 14), ("7", 7), ("14", 14), ("30", 30),
    ("month", calendar.monthrange(date.today().year, date.today().month)[1]),
])
def test_dashboard_activity_ranges(client, admin, rng, expected):
    r = client.get("/api/v1/dashboard", headers=admin, params={"range": rng} if rng else None)
    assert r.status_code == 200, r.text
    act = r.json()["activity"]
    assert len(act) == expected
    today = date.today().isoformat()
    assert all((a["value"] is None) == (a["date"] > today) for a in act)


def test_dashboard_rejects_bad_range(client, admin):
    assert client.get("/api/v1/dashboard", headers=admin, params={"range": "999"}).status_code == 422
