"""Spotzy FastAPI application entry point."""

from fastapi import FastAPI, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config.settings import CSRF_HEADER, settings
from app.routes.admin import router as admin_router
from app.routes.auth import AUTH_PATH
from app.routes.auth import router as auth_router

app = FastAPI(
    title="Spotzy Parking Management System",
    description="Backend API for Spotzy parking management.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.FRONTEND_ORIGIN],
    allow_credentials=True,
    expose_headers=["Retry-After"],
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", CSRF_HEADER],
)


app.include_router(auth_router)
app.include_router(admin_router)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    if not request.url.path.startswith(f"{AUTH_PATH}/"):
        return await request_validation_exception_handler(request, exc)
    # The default FastAPI error response may include the submitted password or token.
    errors = [
        {key: error[key] for key in ("loc", "msg", "type")} for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": errors})


@app.get("/api/health", tags=["Health"])
async def health_check():
    return {"status": "success", "message": "Spotzy backend is running!"}
