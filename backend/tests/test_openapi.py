"""Verify API documentation consumed by clients and deployment tooling."""

import pytest

from app.main import app
from app.routes.auth import AUTH_PATH, GOOGLE_COOKIE, PROOF_COOKIE, REFRESH_COOKIE


@pytest.mark.parametrize(
    "path,errors",
    [
        ("google/link", {401, 403, 409, 429, 503}),
        ("google/reauthenticate", {401, 403, 409, 429, 503}),
        ("change-password", {401, 403, 429}),
        ("set-password", {400, 401, 403, 409, 429}),
        ("login", {401, 403, 429}),
        ("refresh", {401, 403}),
        ("logout", {403}),
        ("logout-all", {401, 403}),
    ],
)
def test_browser_auth_contract(path, errors):
    spec = app.openapi()["paths"][f"{AUTH_PATH}/{path}"]["post"]
    required = {p["name"] for p in spec["parameters"] if p["required"]}
    assert {"Origin", "X-Spotzy-CSRF"} <= required
    assert (REFRESH_COOKIE in required) == (
        path not in ("login", "logout", "logout-all")
    )
    assert (PROOF_COOKIE in required) == (path == "set-password")
    assert bool(spec.get("security")) == (path not in ("login", "refresh", "logout"))
    for status in errors:
        error = spec["responses"][str(status)]
        schema = error["content"]["application/json"]["schema"]
        assert schema["$ref"].endswith("/AuthMessage")
    if 429 in errors:
        assert "Retry-After" in spec["responses"]["429"]["headers"]
    if path != "change-password":
        status = "204" if path.startswith("logout") else "200"
        assert "Set-Cookie" in spec["responses"][status]["headers"]


def test_redirects_and_public_profile():
    spec = app.openapi()
    callback = spec["paths"][f"{AUTH_PATH}/google/callback"]["get"]
    assert {p["name"] for p in callback["parameters"] if p["required"]} == {
        "state",
        GOOGLE_COOKIE,
    }
    start = spec["paths"][f"{AUTH_PATH}/google"]["get"]
    for operation, status in [(start, "302"), (callback, "303")]:
        assert {"Location", "Set-Cookie"} <= operation["responses"][status][
            "headers"
        ].keys()
    profile = spec["components"]["schemas"]["UserProfile"]["properties"]
    assert set(profile) == {
        "id",
        "email",
        "username",
        "full_name",
        "role",
        "has_password",
        "google_linked",
    }
    assert spec["paths"]["/api/v1/admin/dashboard"]["get"]["security"]
