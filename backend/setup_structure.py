
from pathlib import Path

# Project root: backend/
BASE_DIR = Path(__file__).resolve().parent

# Professional application structure
DIRECTORIES = [
    "app",
    "app/config",
    "app/models",
    "app/schemas",
    "app/routes",
    "app/controllers",
    "app/services",
    "app/utils",
    "migrations",
    "migrations/versions",
]

# Python package initialization files
INIT_FILES = [
    "app/__init__.py",
    "app/config/__init__.py",
    "app/models/__init__.py",
    "app/schemas/__init__.py",
    "app/routes/__init__.py",
    "app/controllers/__init__.py",
    "app/services/__init__.py",
    "app/utils/__init__.py",
    "migrations/__init__.py",
    "migrations/versions/__init__.py",
]

# Initial application files
PROJECT_FILES = {
    "app/main.py": '''"""Spotzy FastAPI application entry point."""

from fastapi import FastAPI

app = FastAPI(
    title="Spotzy Parking Management System",
    description="Backend API for Spotzy parking management.",
    version="1.0.0",
)


@app.get("/api/health", tags=["Health"])
async def health_check():
    """Check whether the backend is running."""
    return {
        "status": "success",
        "message": "Spotzy backend is running!"
    }
''',

    "app/config/settings.py": '''"""Application settings."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "Spotzy"
    APP_ENV: str = "development"
    APP_HOST: str = "127.0.0.1"
    APP_PORT: int = 8000

    DATABASE_URL: str

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
''',

    "app/config/database.py": '''"""PostgreSQL database configuration."""

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config.settings import settings


engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy models."""
    pass


def get_db():
    """Provide a database session to API endpoints."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
''',

    "app/models/__init__.py": '''"""Database models package."""

from app.config.database import Base

__all__ = ["Base"]
''',

    ".env.example": '''# Application settings
APP_NAME=Spotzy
APP_ENV=development
APP_HOST=127.0.0.1
APP_PORT=8000

# PostgreSQL database
DATABASE_URL=postgresql+psycopg://postgres:your_password@localhost:5432/spotzy_db
''',

    ".gitignore": '''# Python
__pycache__/
*.py[cod]
*.pyo

# Virtual environment
.venv/
venv/

# Environment variables
.env

# Testing and coverage
.pytest_cache/
.coverage
htmlcov/

# IDE
.vscode/
.idea/

# OS
.DS_Store
''',

    "README.md": '''# Spotzy Backend

Backend API for the Spotzy Parking Management System.

## Technology Stack

- Python
- FastAPI
- Uvicorn
- PostgreSQL
- SQLAlchemy 2.0
- Psycopg 3
- Alembic
- Pydantic Settings

## Run Development Server

```bash
uv run uvicorn app.main:app --reload
```

## API Documentation

http://127.0.0.1:8000/docs

## Health Check

http://127.0.0.1:8000/api/health
''',
}


def create_directories():
    for directory in DIRECTORIES:
        path = BASE_DIR / directory
        path.mkdir(parents=True, exist_ok=True)
        print(f"[DIR]  {directory}")


def create_init_files():
    for file in INIT_FILES:
        path = BASE_DIR / file

        if not path.exists():
            path.write_text(
                '"""Spotzy application package."""\n',
                encoding="utf-8",
            )

        print(f"[INIT] {file}")


def create_project_files():
    for filename, content in PROJECT_FILES.items():
        path = BASE_DIR / filename

        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            print(f"[FILE] {filename}")
        else:
            print(f"[SKIP] {filename} already exists")


def main():
    print("\n====================================")
    print("   SPOTZY BACKEND PROJECT SETUP")
    print("====================================\n")

    if not (BASE_DIR / "pyproject.toml").exists():
        raise FileNotFoundError(
            "pyproject.toml not found. Run this script "
            "inside your initialized backend directory."
        )

    create_directories()
    create_init_files()
    create_project_files()

    print("\n====================================")
    print(" Backend structure created!")
    print("====================================")
    print("\nNext steps:")
    print("1. Install FastAPI and PostgreSQL dependencies.")
    print("2. Configure your .env file.")
    print("3. Initialize Alembic migrations.")
    print("4. Run the FastAPI server.")


if __name__ == "__main__":
    main()
