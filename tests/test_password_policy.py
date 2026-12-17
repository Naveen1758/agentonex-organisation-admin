"""Member passwords: long enough, varied, not well known, not built from the email name."""
import pytest

from agentonex_platform_api.security.passwords import PasswordPolicyError, validate_password_strength


@pytest.mark.parametrize("pw", ["short1A!", "password", "Password1", "Password123!", "alllowercaseletters", "ALLUPPERCASE123", "12345678901234", "Welcome123"])
def test_weak_passwords_are_refused(pw):
    with pytest.raises(PasswordPolicyError):
        validate_password_strength(pw)


def test_password_built_from_the_email_name_is_refused():
    with pytest.raises(PasswordPolicyError):
        validate_password_strength("Naveen#Rocks2026", "naveen@example.com")


@pytest.mark.parametrize("pw", ["StrongPass#2026", "IvyStrongPass#2026", "correct-Horse-battery9"])
def test_good_passwords_pass(pw):
    validate_password_strength(pw, "someone@example.com")


def test_api_answers_422_not_a_server_error_for_a_weak_invite_password():
    from test_effective_permissions import _setup
    _, client, _, _, admin_a, _ = _setup()
    inv = client.post("/api/v1/org-admin/invitations", headers=admin_a, json={"email": "w@alpha.io", "roles": ["VIEWER"], "send_email": False})
    token = inv.json()["invite_url"].split("token=")[-1]
    res = client.post("/api/v1/auth/invitations/accept", json={"token": token, "new_password": "Password1234!"})
    assert res.status_code == 422 and "common" in res.json()["detail"].lower()
    ok = client.post("/api/v1/auth/invitations/accept", json={"token": token, "new_password": "Str0ng-and-long!"})
    assert ok.status_code == 200  # the refused attempt did not use up the invitation


def test_api_refuses_a_weak_password_when_creating_a_user():
    from test_effective_permissions import _setup
    _, client, _, _, admin_a, _ = _setup()
    res = client.post("/api/v1/org-admin/users", headers=admin_a, json={"email": "p@alpha.io", "first_name": "P", "last_name": "Q", "roles": ["VIEWER"], "allowed_layers": ["LAYER_1"], "password": "password"})
    assert res.status_code == 422
