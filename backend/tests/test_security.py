import hashlib
from base64 import urlsafe_b64decode
from unittest.mock import patch

import pytest
from argon2 import Type, extract_parameters

from app.utils import security

PASSWORD = "  पासवर्ड 🅿️ On the road  "


@pytest.fixture(scope="module")
def encoded():
    return security.hash_password(PASSWORD)


def test_argon2id_uses_fresh_salts(encoded):
    params = extract_parameters(encoded)
    assert params.type is Type.ID
    assert params.memory_cost == 65536
    assert params.time_cost == 3
    assert params.parallelism == 4
    assert encoded != security.hash_password(PASSWORD)
    assert PASSWORD not in encoded


def test_password_preserves_unicode_case_and_spaces(encoded):
    assert security.verify_password(PASSWORD, encoded)
    assert not security.verify_password(PASSWORD.strip(), encoded)
    assert not security.verify_password(PASSWORD.lower(), encoded)


@pytest.mark.parametrize("password", ["", None, b"bytes", "\ud800"])
def test_invalid_password_input(password, encoded):
    with pytest.raises(ValueError):
        security.hash_password(password)
    assert not security.verify_password(password, encoded)


@pytest.mark.parametrize(
    "stored",
    [
        "",
        "plaintext",
        "$argon2id$broken",
        b"not text",
        "$argon2id$v=19$m=65536,t=3,p=4$invalid$invalid",
    ],
)
def test_malformed_hash_fails_safely(stored):
    assert not security.verify_password(PASSWORD, stored)


def test_reject_trailing_data_after_null_byte(encoded):
    assert not security.verify_password(PASSWORD, encoded + "\x00extra")


def test_dummy_check_can_never_authenticate():
    with patch.object(security._passwords, "verify", return_value=True) as verify:
        assert not security.verify_password(PASSWORD, None)
        verify.assert_called_once_with(PASSWORD, security._DUMMY_HASH)


@pytest.mark.parametrize(
    ("original", "replacement"),
    [
        ("argon2id", "argon2i"),
        ("m=65536", "m=99999999"),
        ("t=3", "t=999999"),
        ("p=4", "p=999999"),
    ],
)
def test_reject_unsupported_hash_before_expensive_verification(
    encoded, original, replacement
):
    with patch.object(security._passwords, "verify", return_value=False) as verify:
        assert not security.verify_password(
            PASSWORD, encoded.replace(original, replacement)
        )
        verify.assert_called_once_with(PASSWORD, security._DUMMY_HASH)


def test_opaque_token_round_trip():
    token = security.generate_opaque_token()
    raw = token.get_secret_value()
    assert len(urlsafe_b64decode(raw + "=")) == 32
    assert raw not in repr(token)
    assert raw not in str(token)
    digest = security.hash_opaque_token(token)
    assert digest == hashlib.sha256(raw.encode()).hexdigest()
    assert digest == security.hash_opaque_token(raw)
    assert digest != security.hash_opaque_token(security.generate_opaque_token())


@pytest.mark.parametrize("value", [None, "", "a" * 42, "a" * 44, "?" * 43, "é" * 43])
def test_invalid_token(value):
    with pytest.raises(ValueError, match="Invalid token format"):
        security.hash_opaque_token(value)


def test_no_secret_values_in_errors_or_logs(encoded, caplog, capsys):
    raw = security.generate_opaque_token().get_secret_value()
    with pytest.raises(ValueError) as error:
        security.hash_opaque_token(raw + "!")
    assert not security.verify_password(PASSWORD, encoded + "!")
    output = capsys.readouterr()
    for secret in (PASSWORD, encoded, raw):
        assert secret not in str(error.value) + caplog.text + output.out + output.err
