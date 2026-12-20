"""Local Google provider fixtures shared by API and React integration tests."""

from base64 import urlsafe_b64encode
from collections import OrderedDict
from functools import partial
from hashlib import sha256
from time import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from limits.storage import MemoryStorage
from limits.strategies import MovingWindowRateLimiter
from pydantic import SecretStr

from app.config.settings import settings
from app.services import google_service as google
from app.services import rate_limit


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class Provider:
    def __init__(self, key):
        self.key = key
        self.claims = {
            "sub": str(uuid4()),
            "email": f"{uuid4()}@Example.com",
            "name": "Test Driver",
            "email_verified": True,
            "iss": "https://accounts.google.com",
            "aud": settings.GOOGLE_CLIENT_ID,
            "iat": int(time()),
            "exp": int(time()) + 600,
        }
        self.calls = 0
        self.error = None
        self.kid = "test-key"

    def prepare(self, url):
        parts = urlsplit(url)
        assert (parts.scheme, parts.netloc, parts.path) == (
            "https",
            "accounts.google.com",
            "/o/oauth2/v2/auth",
        )
        query = parse_qs(parts.query, strict_parsing=True)
        assert query["response_type"] == ["code"]
        assert query["scope"] == ["openid email profile"]
        assert query["redirect_uri"] == [settings.google_redirect_uri]
        assert query["client_id"] == [settings.GOOGLE_CLIENT_ID]
        assert query["code_challenge_method"] == ["S256"]
        assert "code_verifier" not in query and "client_secret" not in query
        self.challenge = query["code_challenge"][0]
        self.claims["nonce"] = query["nonce"][0]
        return query["state"][0]

    def exchange(self, request):
        self.calls += 1
        assert str(request.url) == "https://oauth2.googleapis.com/token"
        assert request.method == "POST"
        form = parse_qs(request.content.decode())
        assert form["client_id"] == [settings.GOOGLE_CLIENT_ID]
        assert form["client_secret"] == [
            settings.GOOGLE_CLIENT_SECRET.get_secret_value()
        ]
        assert form["grant_type"] == ["authorization_code"]
        assert form["redirect_uri"] == [settings.google_redirect_uri]
        assert form["code"] == ["test-code"]
        verifier = form["code_verifier"][0]
        assert (
            urlsafe_b64encode(sha256(verifier.encode()).digest()).decode().rstrip("=")
            == self.challenge
        )
        if self.error == "timeout":
            raise httpx2.ReadTimeout("timeout")
        if self.error == "denied":
            return httpx2.Response(400, json={"error": "invalid_grant"})
        data = {"access_token": "google-token", "token_type": "Bearer"}
        if self.error != "missing_id_token":
            data["id_token"] = jwt.encode(
                self.claims, self.key, algorithm="RS256", headers={"kid": self.kid}
            )
        return httpx2.Response(200, json=data)


@pytest.fixture
def provider(monkeypatch, signing_key):
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", "test-client")
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_SECRET", SecretStr("test-secret"))
    monkeypatch.setattr(google, "_pending", OrderedDict())
    monkeypatch.setattr(google, "_proofs", OrderedDict())
    monkeypatch.setattr(
        rate_limit, "_limiter", MovingWindowRateLimiter(MemoryStorage())
    )
    fake = Provider(signing_key)
    transport = httpx2.MockTransport(fake.exchange)
    monkeypatch.setattr(
        google, "OAuth2Client", partial(google.OAuth2Client, transport=transport)
    )
    keys = jwt.PyJWKClient("https://example.invalid/keys")
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key(), as_dict=True)
    monkeypatch.setattr(
        keys, "fetch_data", lambda: {"keys": [jwk | {"kid": "test-key"}]}
    )
    monkeypatch.setattr(google, "_keys", keys)
    return fake
