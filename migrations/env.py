"""Runs migrations on the database in AGENTSHIELD_DATABASE_URL."""

import os

from alembic import context
from alembic.util import CommandError

from agentshield.api.database import Base, connect
from agentshield.api.settings import read_database_url
from agentshield.tokens import ConfigError

if context.is_offline_mode():
    raise CommandError("offline mode is not supported")

try:
    engine = connect(read_database_url(os.environ))
except ConfigError as exc:
    raise CommandError(str(exc)) from None

with engine.connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()
engine.dispose()
