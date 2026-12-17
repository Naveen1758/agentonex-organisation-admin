"""Health & Storage: forecast from dated measurements, and the quota change action."""
from datetime import date

from agentonex_platform_api.routes.health_storage import _forecast, org_admin_sees_server

GB = 1024**3


def test_growth_uses_days_between_measurements_not_their_count():
    result = _forecast(30 * GB, 100, [(date(2026, 12, 1), 10 * GB), (date(2026, 12, 11), 30 * GB)])
    assert result["daily_growth_gb"] == 2.0
    assert result["days_until_full"] == 35.0


def test_one_measurement_gives_no_forecast():
    result = _forecast(1 * GB, 100, [(date(2026, 12, 11), 1 * GB)])
    assert result["days_until_full"] is None and result["alert_level"] == "OK"


def test_org_admin_sees_server_only_on_a_single_company_install(monkeypatch):
    monkeypatch.delenv("AGX_ORG_ADMIN_SERVER_METRICS", raising=False)
    assert org_admin_sees_server(1) is True
    assert org_admin_sees_server(2) is False
    monkeypatch.setenv("AGX_ORG_ADMIN_SERVER_METRICS", "false")
    assert org_admin_sees_server(1) is False
    monkeypatch.setenv("AGX_ORG_ADMIN_SERVER_METRICS", "true")
    assert org_admin_sees_server(5) is True
