"""Password and Google authentication, verification and session endpoints."""

import logging
from datetime import UTC, datetime
from typing import Annotated

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Cookie,
    Depends,
    HTTPException,
    Request,
    Response,
)
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import SecretStr
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.config.settings import CSRF_HEADER, settings
from app.dependencies.auth import CurrentClaims, CurrentUser, Database
from app.models import User
from app.routes import auth_docs as docs
from app.routes.auth_docs import (
    AUTH_PATH,
    GOOGLE_CALLBACK,
    GOOGLE_COOKIE,
    LIMIT_ERROR,
    PROOF_COOKIE,
    REFRESH_COOKIE,
    SET_PASSWORD_PATH,
)
from app.schemas.auth import (
    AuthMessage,
    ChangePasswordRequest,
    EmailRequest,
    GoogleAuthorization,
    LinkGoogleRequest,
    LoginRequest,
    RegisterRequest,
    ResetPasswordRequest,
    SetPasswordRequest,
    VerificationResponse,
    VerifyEmailRequest,
)
from app.schemas.token import AccessTokenResponse
from app.schemas.user import UserProfile
from app.services import auth_service, email_service, google_service
from app.services.rate_limit import check_limit
from app.services.token_service import (
    SessionTokens,
    active_session_user,
    revoke_all_sessions,
    revoke_session,
    rotate_session,
)
from app.utils.security import verify_password

logger = logging.getLogger(__name__)
OAUTH_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
router = APIRouter(prefix=AUTH_PATH, tags=["Authentication"])


def require_browser_request(request: Request) -> None:
    # Reject missing and duplicate headers with the same 403 response.
    if request.headers.getlist("origin") != [
        settings.FRONTEND_ORIGIN
    ] or request.headers.getlist(CSRF_HEADER) != ["1"]:
        raise HTTPException(status_code=403, detail="Untrusted browser request")


def set_refresh_cookie(response: Response, tokens: SessionTokens) -> None:
    remaining = (tokens.refresh_expires_at - datetime.now(UTC)).total_seconds()
    response.headers["Cache-Control"] = "no-store"
    response.set_cookie(
        REFRESH_COOKIE,
        tokens.refresh_token.get_secret_value(),
        max_age=max(0, int(remaining)),
        expires=tokens.refresh_expires_at.astimezone(UTC),
        path=AUTH_PATH,
        secure=settings.secure_cookies,
        httponly=True,
        samesite="lax",
    )


def clear_refresh_cookie(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.delete_cookie(
        REFRESH_COOKIE,
        path=AUTH_PATH,
        secure=settings.secure_cookies,
        httponly=True,
        samesite="lax",
    )


def get_active_user(
    request: Request,
    claims: CurrentClaims,
    db: Database,
    _browser: Annotated[None, Depends(require_browser_request)],
) -> User:
    check_limit(request, settings.LOGIN_PER_MINUTE, str(claims.sub))
    user = active_session_user(
        db, request.cookies.get(REFRESH_COOKIE), claims.sub, claims.sid
    )
    if user is None:
        raise HTTPException(401, "Active session required", headers=OAUTH_HEADERS)
    return user


ActiveUser = Annotated[User, Depends(get_active_user)]


def _require_password(user: User, password: SecretStr) -> None:
    if not verify_password(password.get_secret_value(), user.password_hash):
        raise HTTPException(403, "Incorrect current password", headers=OAUTH_HEADERS)


def _start_google(
    response: Response, action: google_service.AccountAction | None = None
) -> str:
    try:
        url, browser = google_service.start_authorization(action)
    except google_service.GoogleUnavailable:
        raise HTTPException(
            503, "Google sign-in unavailable", headers=OAUTH_HEADERS
        ) from None
    response.headers.update(OAUTH_HEADERS)
    response.set_cookie(
        GOOGLE_COOKIE,
        browser.get_secret_value(),
        path=GOOGLE_CALLBACK,
        max_age=settings.OAUTH_STATE_MINUTES * 60,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
    )
    return url


@router.get(
    "/google",
    response_class=RedirectResponse,
    status_code=302,
    responses={
        302: docs.START_REDIRECT,
        **LIMIT_ERROR,
        503: {"model": AuthMessage, "description": "Google sign-in unavailable"},
    },
)
def google_start(request: Request, response: Response) -> Response:
    """Navigate here in the browser to start a Google sign-in."""
    check_limit(request, settings.LOGIN_PER_MINUTE)
    url = _start_google(response)
    response.status_code = 302
    response.headers["Location"] = url
    return response


@router.post(
    "/google/link",
    openapi_extra={"parameters": docs.SESSION},
    responses={200: docs.BIND_BROWSER, **docs.GOOGLE_ERRORS},
)
def google_link(
    data: LinkGoogleRequest, response: Response, user: ActiveUser, claims: CurrentClaims
) -> GoogleAuthorization:
    """Verify the password and return a URL to open in this browser."""
    if user.google_subject is not None:
        raise HTTPException(409, "Google is already linked")
    _require_password(user, data.current_password)
    action = google_service.AccountAction.link(user.id, claims.sid, user.password_hash)
    return GoogleAuthorization(authorization_url=_start_google(response, action))


@router.post(
    "/google/reauthenticate",
    openapi_extra={"parameters": docs.SESSION},
    responses={200: docs.BIND_BROWSER, **docs.GOOGLE_ERRORS},
)
def reauthenticate(
    response: Response, user: ActiveUser, claims: CurrentClaims
) -> GoogleAuthorization:
    """Start fresh Google verification for a first password."""
    if user.password_hash is not None or not user.google_subject:
        raise HTTPException(409, "First password setup is unavailable")
    action = google_service.AccountAction.reauthenticate(
        user.id, claims.sid, user.google_subject
    )
    return GoogleAuthorization(authorization_url=_start_google(response, action))


def _google_redirect(path: str) -> RedirectResponse:
    response = RedirectResponse(
        settings.FRONTEND_ORIGIN + path, status_code=303, headers=OAUTH_HEADERS
    )
    response.delete_cookie(
        GOOGLE_COOKIE,
        path=GOOGLE_CALLBACK,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
    )
    return response


def _finish_google_action(
    db: Session,
    cookie: str | None,
    action: google_service.AccountAction,
    identity: google_service.GoogleIdentity,
) -> RedirectResponse:
    try:
        with db.begin():
            proof = auth_service.complete_google_action(db, cookie, action, identity)
    except IntegrityError as exc:
        if getattr(exc.orig, "sqlstate", None) != "23505":
            raise
        raise google_service.GoogleSignInError from None
    if proof is None:
        logger.info("Google linked for user %s", action.user_id)
        return _google_redirect("/settings?google=linked")
    response = _google_redirect("/settings?google=reauthenticated")
    response.set_cookie(
        PROOF_COOKIE,
        proof.get_secret_value(),
        path=SET_PASSWORD_PATH,
        max_age=settings.OAUTH_STATE_MINUTES * 60,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
    )
    return response


@router.get(
    "/google/callback",
    response_class=RedirectResponse,
    status_code=303,
    openapi_extra={"parameters": docs.CALLBACK},
    responses={303: docs.FINISH_REDIRECT, **LIMIT_ERROR},
)
def google_callback(request: Request, db: Database) -> RedirectResponse:
    """Consume Google's code and state once, then redirect without exposing tokens."""
    params = request.query_params
    # Uvicorn formats its access log from the ASGI scope when sending the response.
    request.scope["query_string"] = b""
    check_limit(request, settings.LOGIN_PER_MINUTE)
    states = params.getlist("state")
    codes = params.getlist("code")
    state = states[0] if len(states) == 1 else ""
    code = codes[0] if len(codes) == 1 and "error" not in params else None
    failure = "/login?error=google_sign_in_failed"
    unavailable = "/login?error=google_unavailable"
    try:
        attempt = google_service.consume_attempt(
            state, request.cookies.get(GOOGLE_COOKIE, "")
        )
        if attempt.action:
            failure = "/settings?error=google_action_failed"
            unavailable = "/settings?error=google_unavailable"
        identity = google_service.exchange_code(attempt, code)
        if attempt.action:
            return _finish_google_action(
                db, request.cookies.get(REFRESH_COOKIE), attempt.action, identity
            )
        with db.begin():
            tokens = auth_service.google_login(db, identity)
            if tokens is None:
                raise google_service.GoogleSignInError
            response = _google_redirect("/auth/google/complete")
            set_refresh_cookie(response, tokens)
    except auth_service.GoogleLinkRequired:
        return _google_redirect("/login?error=google_link_required")
    except google_service.GoogleSignInError:
        logger.info("Google authorization rejected")
        return _google_redirect(failure)
    except google_service.GoogleUnavailable:
        logger.warning("Google sign-in provider unavailable")
        return _google_redirect(unavailable)
    logger.info("Google login succeeded")
    return response


def _verification_response(detail: str) -> VerificationResponse:
    required = settings.REQUIRE_EMAIL_VERIFICATION
    return VerificationResponse(
        verification_required=required,
        detail=detail if required else "Continue to sign in.",
    )


@router.post("/register", status_code=202, responses=LIMIT_ERROR)
def register(
    data: RegisterRequest, request: Request, tasks: BackgroundTasks, db: Database
) -> VerificationResponse:
    """Register a USER and indicate whether verification is required. Duplicate submissions never replace credentials."""
    check_limit(request, settings.REGISTER_PER_MINUTE, data.email)
    with db.begin():
        token = auth_service.register_user(db, data)
    if token is not None:
        tasks.add_task(email_service.send_verification_email, data.email, token)
    return _verification_response(
        "If registration succeeded, check your email to verify your account."
    )


@router.post("/resend-verification", status_code=202, responses=LIMIT_ERROR)
def resend_verification(
    data: EmailRequest, request: Request, tasks: BackgroundTasks, db: Database
) -> VerificationResponse:
    """Replace the pending link without disclosing whether the account exists."""
    check_limit(request, settings.RESEND_PER_MINUTE, data.email)
    with db.begin():
        token = auth_service.resend_verification(db, data.email)
    if token is not None:
        tasks.add_task(email_service.send_verification_email, data.email, token)
    return _verification_response(
        "If your account needs verification, check your email."
    )


@router.post(
    "/verify-email",
    responses={
        **LIMIT_ERROR,
        400: {"model": AuthMessage, "description": "Invalid or expired link"},
    },
)
def verify_email(
    data: VerifyEmailRequest, request: Request, db: Database
) -> AuthMessage:
    """Consume an email verification token once. Login is a separate request."""
    check_limit(request, settings.VERIFY_PER_MINUTE)
    with db.begin():
        if not auth_service.verify_email(db, data.token):
            raise HTTPException(
                status_code=400, detail="Invalid or expired verification link"
            )
    return AuthMessage(detail="Email verified. You can now log in.")


@router.post(
    "/login",
    dependencies=[Depends(require_browser_request)],
    openapi_extra={"parameters": docs.BROWSER},
    responses={
        **LIMIT_ERROR,
        200: docs.ISSUE_SESSION,
        401: {"model": AuthMessage, "description": "Invalid credentials"},
        403: {
            "model": AuthMessage,
            "description": "Untrusted browser request or email verification required",
        },
    },
)
def login(
    data: LoginRequest, request: Request, response: Response, db: Database
) -> AccessTokenResponse:
    """Sign in with a username or email. Return a bearer token and set the refresh cookie."""
    check_limit(request, settings.LOGIN_PER_MINUTE, data.identifier)
    try:
        with db.begin():
            tokens = auth_service.password_login(db, data)
            if tokens is None:
                raise HTTPException(status_code=401, detail="Invalid credentials")
            set_refresh_cookie(response, tokens)
    except auth_service.EmailVerificationRequired:
        raise HTTPException(
            status_code=403, detail="Email verification required"
        ) from None
    logger.info("Password login succeeded")
    return AccessTokenResponse(access_token=tokens.access_token.get_secret_value())


@router.post(
    "/refresh",
    dependencies=[Depends(require_browser_request)],
    openapi_extra={"parameters": docs.SESSION},
    response_model=AccessTokenResponse,
    responses={
        200: docs.ISSUE_SESSION,
        401: {
            "model": AuthMessage,
            "description": "Session unavailable or expired",
            **docs.END_SESSION,
        },
        403: {"model": AuthMessage, "description": "Untrusted browser request"},
    },
)
def refresh(request: Request, response: Response, db: Database):
    """Rotate the HttpOnly cookie and return a short-lived bearer token."""
    with db.begin():
        tokens = rotate_session(db, request.cookies.get(REFRESH_COOKIE))
        if tokens is not None:
            set_refresh_cookie(response, tokens)
    if tokens is None:
        error = JSONResponse({"detail": "Invalid refresh session"}, status_code=401)
        clear_refresh_cookie(error)
        return error
    return AccessTokenResponse(access_token=tokens.access_token.get_secret_value())


@router.post(
    "/logout",
    status_code=204,
    dependencies=[Depends(require_browser_request)],
    openapi_extra={"parameters": docs.BROWSER},
    responses={
        204: docs.END_SESSION,
        403: {"model": AuthMessage, "description": "Untrusted browser request"},
    },
)
def logout(
    response: Response,
    db: Database,
    cookie: Annotated[
        str | None, Cookie(alias=REFRESH_COOKIE, description="HttpOnly session to end")
    ] = None,
) -> None:
    """End the current session and clear its cookie, including on repeated logout."""
    with db.begin():
        revoke_session(db, cookie)
    clear_refresh_cookie(response)


@router.get(
    "/me",
    responses={
        401: {"model": AuthMessage, "description": "Missing or invalid authentication"}
    },
)
def current_profile(user: CurrentUser) -> UserProfile:
    """Return the signed-in account's profile and available sign-in methods."""
    return UserProfile(
        id=user.id,
        full_name=user.full_name,
        username=user.username,
        email=user.email,
        role=user.role,
        has_password=user.password_hash is not None,
        google_linked=user.google_subject is not None,
    )


@router.post(
    "/logout-all",
    status_code=204,
    openapi_extra={"parameters": docs.BROWSER},
    responses={
        204: docs.END_SESSION,
        401: {"model": AuthMessage, "description": "Missing or invalid authentication"},
        403: {"model": AuthMessage, "description": "Untrusted browser request"},
    },
)
def logout_all(
    response: Response,
    user: CurrentUser,
    db: Database,
    _browser: Annotated[None, Depends(require_browser_request)],
) -> None:
    """End all refresh sessions for the bearer account and clear the browser cookie."""
    # The current-user lookup already opened this request's transaction.
    revoke_all_sessions(db, user.id)
    db.commit()
    clear_refresh_cookie(response)


@router.post(
    "/set-password",
    openapi_extra={"parameters": [*docs.SESSION, docs.PROOF]},
    responses={
        **docs.SETTINGS_ERRORS,
        200: docs.cookie_response(PROOF_COOKIE, SET_PASSWORD_PATH, "Clear"),
        400: {
            "model": AuthMessage,
            "description": "A username is missing or the existing username was changed.",
        },
        409: {
            "model": AuthMessage,
            "description": "Username taken or first password already set.",
        },
    },
)
def set_password(
    data: SetPasswordRequest,
    response: Response,
    user: ActiveUser,
    claims: CurrentClaims,
    db: Database,
    request: Request,
) -> AuthMessage:
    """Add a first password to this Google account using a single-use proof."""
    if user.password_hash is not None or not user.google_subject:
        raise HTTPException(409, "First password setup is unavailable")
    action = google_service.AccountAction.reauthenticate(
        user.id, claims.sid, user.google_subject
    )
    if not google_service.consume_password_proof(
        request.cookies.get(PROOF_COOKIE, ""), action
    ):
        raise HTTPException(403, "Fresh Google verification required")
    if not auth_service.set_first_password(db, user, data.username, data.new_password):
        raise HTTPException(400, "Supply a missing username or keep the existing one")
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        if getattr(exc.orig, "sqlstate", None) != "23505":
            raise
        raise HTTPException(409, "Username unavailable") from None
    response.delete_cookie(
        PROOF_COOKIE,
        path=SET_PASSWORD_PATH,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
    )
    logger.info("First password set for user %s", claims.sub)
    return AuthMessage(detail="Password set. You can now use either sign-in method.")


@router.post(
    "/change-password",
    openapi_extra={"parameters": docs.SESSION},
    responses=docs.SETTINGS_ERRORS,
)
def change_password(
    data: ChangePasswordRequest, user: ActiveUser, claims: CurrentClaims, db: Database
) -> AuthMessage:
    """Change the password and keep only the current refresh session."""
    _require_password(user, data.current_password)
    auth_service.change_password(db, user, claims.sid, data.new_password)
    db.commit()
    logger.info("Password changed for user %s", claims.sub)
    return AuthMessage(detail="Password changed. Other refresh sessions have ended.")


def _deliver_password_reset(engine: Engine, email: str) -> None:
    # Do the lookup after responding, using a separate session on the same engine.
    try:
        with Session(engine) as db, db.begin():
            token = auth_service.request_password_reset(db, email)
    except SQLAlchemyError:
        logger.error("Could not issue a password reset link")
        return
    if token is not None:
        email_service.send_password_reset_email(email, token)


@router.post("/forgot-password", status_code=202, responses=LIMIT_ERROR)
def forgot_password(
    data: EmailRequest, request: Request, tasks: BackgroundTasks, db: Database
) -> AuthMessage:
    """Queue recovery without revealing which email addresses have passwords."""
    check_limit(request, settings.RECOVERY_PER_MINUTE, data.email)
    tasks.add_task(_deliver_password_reset, db.get_bind(), data.email)
    return AuthMessage(
        detail="If your account is eligible, check your email for a reset link."
    )


@router.post(
    "/reset-password",
    responses={
        **LIMIT_ERROR,
        400: {"model": AuthMessage, "description": "Invalid or expired link"},
    },
)
def reset_password(
    data: ResetPasswordRequest, request: Request, db: Database
) -> AuthMessage:
    """Replace the password and revoke every refresh session in one transaction."""
    check_limit(request, settings.VERIFY_PER_MINUTE)
    with db.begin():
        if not auth_service.reset_password(db, data.token, data.new_password):
            raise HTTPException(400, "Invalid or expired password reset link")
    logger.info("Password reset completed")
    return AuthMessage(detail="Password reset. Please log in again.")
