"""Run migrations against the same engine and metadata as the API."""

from logging.config import fileConfig

from alembic import context
from sqlalchemy.engine import Connection

from app.config.database import engine
from app.models import Base

config = context.config
if config.config_file_name and "connection" not in config.attributes:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def run_migrations(connection: Connection | None = None) -> None:
    context.configure(
        connection=connection,
        url=engine.url if connection is None else None,
        target_metadata=target_metadata,
        literal_binds=context.is_offline_mode(),
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    run_migrations()
elif "connection" in config.attributes:
    # A caller can run the migration and schema check in one transaction.
    run_migrations(config.attributes["connection"])
else:
    with engine.connect() as connection:
        run_migrations(connection)
