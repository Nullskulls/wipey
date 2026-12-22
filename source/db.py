import os
from dotenv import load_dotenv
from sqlalchemy import String, Text, create_engine, event, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.schema import CreateSchema

load_dotenv()

DATABASE_URL = os.environ["DATABASE_URL"]

if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

engine = create_engine(DATABASE_URL)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    __table_args__ = {"schema": "wipey"}

    id: Mapped[int] = mapped_column(primary_key=True)
    slack_user_id: Mapped[str] = mapped_column(
        String(50), unique=True, nullable=False)
    encrypted_token: Mapped[str] = mapped_column(Text, nullable=False)
    is_admin: Mapped[bool] = mapped_column(default=False)


# Postgres needs the schema before its tables. SQLite has no CREATE
# SCHEMA; there the schema is an attached database. The check comes
# first because CREATE SCHEMA IF NOT EXISTS still needs CREATE on the
# database, which a role given an existing schema may lack.
@event.listens_for(User.__table__, "before_create")
def _create_schema(table, connection, **kw):
    if (connection.dialect.name == "postgresql"
            and not inspect(connection).has_schema(table.schema)):
        connection.execute(CreateSchema(table.schema))


Base.metadata.create_all(engine)


class DatabaseMethods:
    # Bolt runs listeners on several threads and a Session isn't thread
    # safe, so every call opens its own short-lived session.
    def __init__(self, session_factory):
        self.session_factory = session_factory

    def add_user(self, slack_user_id, encrypted_token, is_admin=False):
        new_user = User(
            slack_user_id=slack_user_id,
            encrypted_token=encrypted_token,
            is_admin=is_admin)
        with self.session_factory() as session:
            try:
                session.add(new_user)
                session.commit()
                return new_user
            except IntegrityError as e:
                session.rollback()
                raise ValueError(str(e.orig))

    def get_user(self, slack_user_id):
        with self.session_factory() as session:
            return self._get_user(session, slack_user_id)

    def _get_user(self, session, slack_user_id):
        stmt = select(User).where(User.slack_user_id == slack_user_id)
        return session.execute(stmt).scalar_one_or_none()

    def update_user_token(self, slack_user_id, new_encrypted_token):
        with self.session_factory() as session:
            if not (user := self._get_user(session, slack_user_id)):
                raise ValueError(
                    f"User with Slack ID: {slack_user_id} not found")

            user.encrypted_token = new_encrypted_token
            session.commit()
            return user

    def delete_user(self, slack_user_id):
        with self.session_factory() as session:
            if not (user := self._get_user(session, slack_user_id)):
                raise ValueError(
                    f"User with Slack ID: {slack_user_id} not found")

            session.delete(user)
            session.commit()


# expire_on_commit=False keeps returned users readable after their
# session closes.
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
methods = DatabaseMethods(session_factory=SessionLocal)
