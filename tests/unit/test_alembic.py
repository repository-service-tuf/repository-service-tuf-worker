# SPDX-FileCopyrightText: 2026 Repository Service for TUF Contributors
#
# SPDX-License-Identifier: MIT

import pytest

from alembic import command
from alembic.config import Config


@pytest.mark.parametrize(
    "server, expected_url",
    [
        ("postgresql://db/repo", "postgresql+psycopg2://db/repo"),
        ("db/repo", "postgresql+psycopg2://db/repo"),
        ("postgresql+psycopg://db/repo", "postgresql+psycopg://db/repo"),
        ("mysql+pymysql://db/repo", "mysql+pymysql://db/repo"),
    ],
)
def test_alembic_db_driver(monkeypatch, server, expected_url):
    monkeypatch.setenv("RSTUF_DB_SERVER", server)
    monkeypatch.setenv("RSTUF_DB_USER", "")
    config = Config()
    config.set_main_option("script_location", "alembic")

    # Run env.py in offline mode without connecting to a database.
    command.ensure_version(config, sql=True)

    assert config.get_main_option("sqlalchemy.url") == expected_url
