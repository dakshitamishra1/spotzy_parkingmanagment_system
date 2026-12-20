import httpx2
import pytest

from app.main import app


@pytest.fixture
async def client():
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(
        transport=transport, base_url="http://localhost:8000"
    ) as api:
        yield api


@pytest.mark.anyio
async def test_health(client):
    response = await client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "success",
        "message": "Spotzy backend is running!",
    }


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("origin", "status"),
    [
        ("http://localhost:5173", 200),
        ("http://localhost:5174", 400),
        ("https://untrusted.example", 400),
    ],
)
async def test_credentialed_preflight(client, origin, status):
    response = await client.options(
        "/api/health",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type,x-spotzy-csrf",
        },
    )
    assert response.status_code == status
    if status == 200:
        assert response.headers["access-control-allow-origin"] == origin
        assert response.headers["access-control-allow-credentials"] == "true"
    else:
        assert "access-control-allow-origin" not in response.headers


@pytest.mark.anyio
async def test_browser_can_read_retry_delay(client, monkeypatch):
    from limits.storage import MemoryStorage
    from limits.strategies import MovingWindowRateLimiter

    from app.config.settings import settings
    from app.services import rate_limit

    monkeypatch.setattr(
        rate_limit, "_limiter", MovingWindowRateLimiter(MemoryStorage())
    )
    monkeypatch.setattr(settings, "LOGIN_PER_MINUTE", 1)
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", None)
    headers = {"Origin": settings.FRONTEND_ORIGIN}
    start = "/api/v1/auth/google"
    assert (await client.get(start, headers=headers)).status_code == 503
    response = await client.get(start, headers=headers)
    assert response.status_code == 429
    assert "retry-after" in response.headers["access-control-expose-headers"].lower()
    assert int(response.headers["retry-after"]) > 0
