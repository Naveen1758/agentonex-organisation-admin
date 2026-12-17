"""Scoped Secrets Manager permissions: one Role Builder entry per layer (Layer 1 has none)."""
from __future__ import annotations

from typing import Any, Iterable

SECRET_LAYERS = ("LAYER_2", "LAYER_3", "LAYER_4", "LAYER_5")

# action -> (Role Builder column, description)
_ACTIONS = {
    "create": ("C", "Add new secret keys"),
    "read": ("R", "Open the layer's secrets and reveal values"),
    "update": ("U", "Change existing secret values"),
    "delete": ("D", "Delete secret keys"),
}


def secret_code(layer_code: str, action: str) -> str:
    return f"secrets_{layer_code.lower()}:{action}"


SECRET_PERMISSION_CODES = frozenset(secret_code(layer, a) for layer in SECRET_LAYERS for a in _ACTIONS)


def secret_module(layer_code: str) -> dict[str, Any]:
    """Role Builder module for one layer, in the same shape as the other catalog modules."""
    module_id = f"{layer_code.lower()}_scoped_secrets"
    return {
        "id": module_id,
        "node_id": module_id,
        "category": "Secrets",
        "name": "Scoped Secrets Manager",
        "desc": "View and manage this layer's secrets.",
        "crudx": {col: {"code": secret_code(layer_code, a), "tooltip": tip} for a, (col, tip) in _ACTIONS.items()},
        "operations": [
            {"action": a, "label": a.title(), "code": secret_code(layer_code, a), "aliases": [], "description": tip}
            for a, (_, tip) in _ACTIONS.items()
        ],
        "resource_types": [],
    }


def implied_secret_view_codes(permissions: Iterable[str]) -> list[str]:
    """Any secrets action also needs that layer's view permission."""
    have = {p.strip().lower() for p in permissions}
    return [
        secret_code(layer, "read")
        for layer in SECRET_LAYERS
        if secret_code(layer, "read") not in have and any(secret_code(layer, a) in have for a in _ACTIONS)
    ]
