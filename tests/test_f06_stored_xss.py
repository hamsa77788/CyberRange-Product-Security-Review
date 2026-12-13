
import sqlite3
import pytest
from werkzeug.security import generate_password_hash
from app import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "test.sqlite"
    upload_path = tmp_path / "uploads"
    upload_path.mkdir()

    monkeypatch.setitem(app.config, "DATABASE", str(db_path))
    monkeypatch.setitem(app.config, "UPLOAD_FOLDER", str(upload_path))
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "SECRET_KEY", "test-only-secret")

    with app.test_client() as client:
        client.get("/login")

        response = client.post(
            "/login",
            data={
                "identity": "sara",
                "password": "SaraPass!2026"
            }
        )
        assert response.status_code == 302

        yield client


def create_challenge(description):
    with sqlite3.connect(app.config["DATABASE"]) as conn:
        cursor = conn.execute(
            """
            INSERT INTO challenges
            (competition_id, title, category, description, points,
             flag_hash, hint, file_name, is_published)
            VALUES (1, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                "XSS Test Challenge",
                "Web",
                description,
                100,
                generate_password_hash("flag{test}"),
                "Test hint",
                None
            )
        )
        return cursor.lastrowid


def test_stored_xss_is_escaped(client):
    malicious_payload = '<img src=x onerror=alert(1)>'
    challenge_id = create_challenge(malicious_payload)

    response = client.get(f"/challenge/{challenge_id}")
    html = response.get_data(as_text=True)

    assert response.status_code == 200
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert malicious_payload not in html


def test_normal_content_still_works(client):
    description = "This is a normal challenge description."
    challenge_id = create_challenge(description)

    response = client.get(f"/challenge/{challenge_id}")
    html = response.get_data(as_text=True)

    assert response.status_code == 200
    assert description in html
