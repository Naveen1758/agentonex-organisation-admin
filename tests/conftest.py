"""Shared test setup.

Custom roles belong to one layer in the product. Most of this suite exercises the permission engine with roles that
span layers (older roles still exist), so it opts out of the rule here. ``test_one_layer_roles.py`` turns it back on.
"""
import os

os.environ.setdefault("ALLOW_MULTI_LAYER_CUSTOM_ROLES", "true")
