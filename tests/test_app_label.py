"""Audit entries name the app they came from, from the browser's Origin/Referer."""
import pytest
from starlette.requests import Request

from agentonex_platform_api.security.app_label import app_label, layer_app_name


def _req(**headers):
    return Request({"type": "http", "headers": [(k.encode(), v.encode()) for k, v in headers.items()], "client": ("127.0.0.1", 1)})


@pytest.mark.parametrize("headers,expected", [
    ({"origin": "http://localhost:3100"}, "Business"),
    ({"origin": "http://localhost:3000"}, "Studio"),
    ({"origin": "http://localhost:3200"}, "Portal"),
    ({"origin": "http://localhost:9999"}, None),
    ({"origin": "https://bi.example.com"}, "Business"),
    ({"origin": "https://execution.example.com"}, "Execution"),
    ({"origin": "https://example.com"}, "Portal"),
    ({"referer": "https://studio.example.com/projects/1"}, "Studio"),
    ({}, None),
    ({"origin": "http://[bad"}, None),
])
def test_app_label(headers, expected):
    assert app_label(_req(**headers)) == expected


def test_layer_names():
    assert layer_app_name("layer_3") == "Studio" and layer_app_name("LAYER_2") == "Business" and layer_app_name("x") is None
