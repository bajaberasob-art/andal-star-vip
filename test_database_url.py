import unittest

from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from database_url import database_url


class DatabaseUrlTests(unittest.TestCase):
    def test_render_engine_loads_installed_driver_without_connecting(self):
        for scheme in ("postgresql", "postgres", "postgresql+psycopg", "postgresql+psycopg2"):
            with self.subTest(scheme=scheme):
                suffix = "postgres.demo:x%40y%2Fz@pooler.example.org:5432/postgres?sslmode=require"
                app = Flask(__name__)
                app.config["SQLALCHEMY_DATABASE_URI"] = database_url(scheme + "://" + suffix)
                db = SQLAlchemy(app)
                with app.app_context():
                    self.assertEqual(db.engine.dialect.dbapi.__name__, "psycopg2")
                    self.assertEqual(db.engine.url.password, "x@y/z")
                    self.assertEqual(db.engine.url.query["sslmode"], "require")
                    db.engine.dispose()

    def test_sqlite_unchanged(self):
        self.assertEqual(database_url("sqlite:///test.db"), "sqlite:///test.db")
