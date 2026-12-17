"""The Layer 1 admin permissions are split into clear groups in the Role Builder and nothing was lost."""
from __future__ import annotations

import json
from pathlib import Path

from agentonex_authz.registry import manifest_to_layer_section, validate_manifest

MANIFEST = Path(__file__).resolve().parents[1] / "src/agentonex_platform_api/permission_manifests/portal.json"

# Every admin code the builder offered before the regrouping.
PREVIOUS_ADMIN_CODES = {
    "portal:read", "portal:execute",
    "user:read", "user:create", "user:update", "user:delete", "user:execute",
    "role:read", "role:create", "role:update", "role:delete", "role:assign",
    "dashboard:read", "dashboard:admin",
    "tenant:read", "tenant:update", "tenant:write", "tenant:api_key:create", "tenant:api_key:revoke", "tenant:security:manage",
    "integration:read", "integration:create", "integration:update", "integration:delete", "integration:test",
    "billing:read", "billing:alert:create", "billing:update", "billing:alert:delete", "billing:export",
}


def _section() -> dict:
    manifest = validate_manifest(json.loads(MANIFEST.read_text(encoding="utf-8")))
    return manifest_to_layer_section(manifest)


def _codes(section: dict) -> set[str]:
    out: set[str] = set()
    for mod in section["modules"]:
        for op in mod["operations"]:
            out.add(op["code"])
            out.update(op["aliases"])
    return out


def test_manifest_is_valid_and_loses_no_admin_permission() -> None:
    assert PREVIOUS_ADMIN_CODES <= _codes(_section())


def test_admin_permissions_are_split_into_several_groups() -> None:
    groups: dict[str, list[str]] = {}
    for mod in _section()["modules"]:
        groups.setdefault(mod["category"], []).append(mod["name"])
    assert groups["People & Access"] == ["Members & Staff Directory", "Roles & Custom Permissions"]
    assert groups["Organisation & Security"] == ["Organisation Profile", "API Keys", "Sign-in & Security Policy"]
    assert "Subscription & Plan" in groups["Billing, Usage & Plan"]
    assert groups["Integrations & Email"] == ["Global Integrations & Webhooks"]


def test_api_keys_and_security_policy_can_be_granted_separately() -> None:
    by_name = {m["name"]: {op["code"] for op in m["operations"]} for m in _section()["modules"]}
    assert "tenant:api_key:create" in by_name["API Keys"] and "tenant:security:manage" not in by_name["API Keys"]
    assert "tenant:security:manage" in by_name["Sign-in & Security Policy"]
    assert "tenant:api_key:create" not in by_name["Organisation Profile"]


def test_previously_hidden_valid_permissions_are_now_offered() -> None:
    assert {"member:manage", "subscription:read", "subscription:write"} <= _codes(_section())


def test_dangerous_ownership_permissions_stay_out_of_the_admin_groups() -> None:
    admin_codes = _codes(_section())
    assert "tenant:delete" not in admin_codes and "tenant:ownership:transfer" not in admin_codes
