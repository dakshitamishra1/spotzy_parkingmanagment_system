"""OpenAPI details for browser-managed headers, cookies and OAuth redirects."""

from app.config.settings import CSRF_HEADER
from app.schemas.auth import AuthMessage

AUTH_PATH = "/api/v1/auth"
REFRESH_COOKIE = "spotzy_refresh"
GOOGLE_COOKIE = "spotzy_google_login"
PROOF_COOKIE = "spotzy_password_proof"
SET_PASSWORD_PATH = f"{AUTH_PATH}/set-password"
GOOGLE_CALLBACK = f"{AUTH_PATH}/google/callback"


def parameter(location: str, name: str, description: str, *, required: bool = True):
    return {
        "in": location,
        "name": name,
        "required": required,
        "description": description,
        "schema": {"type": "string"},
    }


BROWSER = [
    parameter("header", "Origin", "Browser origin must match FRONTEND_ORIGIN."),
    parameter("header", CSRF_HEADER, "Send exactly 1."),
]
SESSION = [
    *BROWSER,
    parameter("cookie", REFRESH_COOKIE, "Active HttpOnly refresh session."),
]
PROOF = parameter("cookie", PROOF_COOKIE, "One-use HttpOnly Google verification proof.")
CALLBACK = [
    parameter("query", "state", "Single-use state bound to the initiating browser."),
    parameter("query", "code", "Google authorization code on success.", required=False),
    parameter(
        "query", "error", "Google error on cancellation or denial.", required=False
    ),
    parameter("cookie", GOOGLE_COOKIE, "HttpOnly browser binding for this attempt."),
    parameter(
        "cookie",
        REFRESH_COOKIE,
        "Required for linking and first-password verification.",
        required=False,
    ),
]


def cookie_response(cookie: str, path: str, action: str):
    return {
        "headers": {
            "Set-Cookie": {
                "description": f"{action} {cookie}. HttpOnly, SameSite=Lax, Secure on HTTPS, Path={path}.",
                "schema": {"type": "string"},
            }
        }
    }


ISSUE_SESSION = cookie_response(REFRESH_COOKIE, AUTH_PATH, "Issue or rotate")
END_SESSION = cookie_response(REFRESH_COOKIE, AUTH_PATH, "Clear")
BIND_BROWSER = cookie_response(GOOGLE_COOKIE, GOOGLE_CALLBACK, "Set")
START_REDIRECT = {
    "description": "Start Google authorization in the browser.",
    "headers": {
        **BIND_BROWSER["headers"],
        "Location": {
            "schema": {"type": "string", "format": "uri"},
            "description": "Google authorization URL.",
        },
    },
}
FINISH_REDIRECT = {
    "description": "Return to the configured frontend after success, cancellation or rejection.",
    "headers": {
        "Location": {
            "schema": {"type": "string", "format": "uri"},
            "description": "Google completion, login or account settings.",
        },
        "Set-Cookie": {
            "schema": {"type": "string"},
            "description": (
                f"Clear {GOOGLE_COOKIE}. On sign-in issue {REFRESH_COOKIE} at {AUTH_PATH}. "
                f"On first-password verification issue {PROOF_COOKIE} at {SET_PASSWORD_PATH}. "
                "All are HttpOnly, SameSite=Lax and Secure on HTTPS."
            ),
        },
    },
}
LIMIT_ERROR = {
    429: {
        "model": AuthMessage,
        "description": "Too many attempts.",
        "headers": {
            "Retry-After": {
                "description": "Seconds before retrying.",
                "schema": {"type": "integer"},
            }
        },
    }
}
SETTINGS_ERRORS = {
    **LIMIT_ERROR,
    401: {
        "model": AuthMessage,
        "description": "A valid bearer token and its active refresh session are required.",
    },
    403: {
        "model": AuthMessage,
        "description": "Untrusted browser, incorrect password or missing fresh verification.",
    },
}
GOOGLE_ERRORS = {
    **SETTINGS_ERRORS,
    409: {
        "model": AuthMessage,
        "description": "This account already has the requested sign-in method.",
    },
    503: {"model": AuthMessage, "description": "Google sign-in is unavailable."},
}
