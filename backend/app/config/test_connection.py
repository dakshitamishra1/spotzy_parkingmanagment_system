"""Run the PostgreSQL connectivity check with python -m app.config.test_connection."""

from sqlalchemy import text

from app.config.database import engine


def test_database_connection():
    with engine.connect() as connection:
        if connection.scalar(text("SELECT 1")) != 1:
            raise RuntimeError("Unexpected PostgreSQL connection check result")


if __name__ == "__main__":
    test_database_connection()
    print("PostgreSQL connection successful!")
