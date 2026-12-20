"""Run the initial Alembic revision on a private, socket-free PostgreSQL database."""

import os
import shutil
import subprocess
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from alembic import command
from alembic.config import Config

from app.config.settings import BACKEND_DIR
from app.models import Base

REVISION = "1692919b3336"


def migration_sql(direction, target):
    output = StringIO()
    config = Config(output_buffer=output)
    config.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    direction(config, target, sql=True)
    return output.getvalue()


@pytest.fixture(scope="module")
def postgres():
    if not shutil.which("pg_config") or (hasattr(os, "geteuid") and os.geteuid() == 0):
        pytest.skip("PostgreSQL server tools and a non-root user are required")
    bindir = Path(subprocess.check_output(["pg_config", "--bindir"], text=True).strip())
    if not all((bindir / name).exists() for name in ("initdb", "postgres")):
        pytest.skip("Install the PostgreSQL server binaries to test migrations")

    with TemporaryDirectory(prefix="spotzy-pg-") as data:
        subprocess.run(
            [
                bindir / "initdb",
                "-D",
                data,
                "--no-sync",
                "--auth=reject",
                "--locale=C",
                "--encoding=UTF8",
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        def execute(sql, expected_error=None):
            # In single-user mode -j reads multiline SQL terminated by a blank line.
            result = subprocess.run(
                [
                    bindir / "postgres",
                    "--single",
                    "-j",
                    "-D",
                    data,
                    "-c",
                    "log_error_verbosity=verbose",
                    "postgres",
                ],
                input=sql + "\n\n",
                text=True,
                capture_output=True,
                check=True,
            )
            errors = [line for line in result.stderr.splitlines() if "ERROR:" in line]
            if expected_error:
                assert len(errors) == 1 and expected_error in errors[0], result.stderr
            else:
                assert not errors, result.stderr
            return result.stdout

        yield execute


@pytest.fixture(scope="module")
def migrated(postgres):
    upgrade = migration_sql(command.upgrade, REVISION)
    postgres(upgrade)
    postgres(migration_sql(command.downgrade, f"{REVISION}:base"))
    remaining = postgres(
        "SELECT count(*) AS remaining FROM pg_tables WHERE schemaname = 'public';"
    )
    # Only Alembic's empty revision table remains.
    assert 'remaining = "1"' in remaining
    # A fresh offline upgrade script always creates its own revision table.
    postgres("DROP TABLE alembic_version;")
    postgres(upgrade)
    postgres("""
        INSERT INTO users (full_name, email, username, password_hash)
        VALUES ('Sam', 'sam@example.com', 'Sam', 'hash-1');
        INSERT INTO users (full_name, email, google_subject)
        VALUES ('Lee', 'lee@example.com', 'ABC'), ('Kai', 'kai@example.com', 'abc');
    """)
    return postgres


def test_schema_matches_model_columns_and_indexes(migrated):
    for table in Base.metadata.sorted_tables:
        columns = migrated(f"""
            SELECT string_agg(column_name, ',' ORDER BY ordinal_position) AS names
            FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = '{table.name}';
        """)
        assert f'names = "{",".join(table.columns.keys())}"' in columns
        indexes = migrated(
            f"SELECT indexname FROM pg_indexes WHERE tablename = '{table.name}';"
        )
        for index in table.indexes:
            assert f'indexname = "{index.name}"' in indexes


def test_database_defaults(migrated):
    rows = migrated("""
        SELECT count(*) AS accounts FROM users
        WHERE role = 'USER' AND is_active AND email_verified_at IS NULL
        AND id IS NOT NULL AND created_at IS NOT NULL AND updated_at IS NOT NULL;
    """)
    assert 'accounts = "3"' in rows


@pytest.mark.parametrize(
    ("values", "sqlstate"),
    [
        ("'SAM@example.com', 'other', 'hash', NULL, 'USER'", "23505"),
        ("'new@example.com', 'sam', 'hash', NULL, 'USER'", "23505"),
        ("'new@example.com', NULL, NULL, 'ABC', 'USER'", "23505"),
        ("'new@example.com', NULL, NULL, NULL, 'USER'", "23514"),
        ("'new@example.com', NULL, 'hash', NULL, 'USER'", "23514"),
        ("'new@example.com', 'a@b', 'hash', NULL, 'USER'", "23514"),
        ("'new@example.com', 'valid', 'hash', NULL, 'ROOT'", "23514"),
    ],
)
def test_reject_invalid_accounts(migrated, values, sqlstate):
    migrated(
        "INSERT INTO users (full_name, email, username, password_hash, google_subject, role)"
        f" VALUES ('New', {values});",
        sqlstate,
    )


def test_refresh_token_ownership_and_rotation(migrated):
    migrated("""
        INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at)
        SELECT id, id, 'original', now() + interval '7 days' FROM users WHERE username = 'Sam';
        INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at)
        SELECT user_id, family_id, 'next', expires_at FROM refresh_tokens;
        INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at)
        SELECT user_id, gen_random_uuid(), 'other', expires_at FROM refresh_tokens LIMIT 1;
        INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at)
        SELECT users.id, family_id, 'cross-user', expires_at FROM users CROSS JOIN refresh_tokens
        WHERE users.google_subject = 'ABC' AND token_hash = 'original';
    """)
    migrated(
        """
        INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at)
        SELECT user_id, family_id, token_hash, expires_at FROM refresh_tokens LIMIT 1;
    """,
        "23505",
    )
    update = """
        UPDATE refresh_tokens SET revoked_at = now(),
        replaced_by = (SELECT id FROM refresh_tokens WHERE token_hash = '{}')
        WHERE token_hash = 'original';
    """
    migrated(update.format("other"), "23503")
    migrated(update.format("cross-user"), "23503")
    migrated(update.format("original"), "23514")
    migrated(update.format("next"))


def test_verification_token_constraints(migrated):
    insert = """
        INSERT INTO verification_tokens (user_id, token_hash, purpose, expires_at)
        SELECT id, 'verification', '{}', now() + interval '1 hour' FROM users LIMIT 1;
    """
    migrated(insert.format("UNKNOWN"), "23514")
    migrated(insert.format("EMAIL_VERIFICATION"))
    migrated(insert.format("PASSWORD_RESET"), "23505")
    migrated("UPDATE verification_tokens SET user_id = gen_random_uuid();", "23503")
    migrated("UPDATE verification_tokens SET expires_at = created_at;", "23514")
