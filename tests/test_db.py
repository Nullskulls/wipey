from types import SimpleNamespace

import pytest
from sqlalchemy import create_mock_engine

from conftest import db


@pytest.mark.parametrize("exists", [False, True])
def test_create_all_creates_the_schema_only_when_missing_on_postgres(
        monkeypatch, exists):
    # A mock engine records DDL but can't be inspected, so the schema
    # lookup is faked.
    monkeypatch.setattr(db, "inspect", lambda connection: SimpleNamespace(
        has_schema=lambda schema: schema == "wipey" and exists))
    statements = []
    engine = create_mock_engine(
        "postgresql://",
        lambda sql, *args, **kwargs: statements.append(
            str(sql.compile(dialect=engine.dialect)).strip()))

    db.Base.metadata.create_all(engine, checkfirst=False)

    if not exists:
        assert statements.pop(0) == "CREATE SCHEMA wipey"
    assert len(statements) == 1
    assert statements[0].startswith("CREATE TABLE wipey.users")
