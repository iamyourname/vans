# models.py
from sqlalchemy import Table, Column, Integer, String, MetaData, ForeignKey, DateTime, Boolean
import datetime

metadata = MetaData()

users = Table(
    "users", metadata,
    Column("id", Integer, primary_key=True),
    Column("username", String, unique=True, nullable=False),
    Column("password_hash", String, nullable=False),
    Column("created_at", DateTime, default=datetime.datetime.utcnow),
)

peers = Table(
    "peers", metadata,
    Column("id", Integer, primary_key=True),
    Column("user_id", Integer, ForeignKey("users.id")),
    Column("name", String),
    Column("private_key", String),
    Column("public_key", String),
    Column("address", String),  # e.g. 10.10.10.2/32
    Column("allowed_ips", String, default="0.0.0.0/0"),
    Column("created_at", DateTime, default=datetime.datetime.utcnow),
    Column("active", Boolean, default=True),
)
