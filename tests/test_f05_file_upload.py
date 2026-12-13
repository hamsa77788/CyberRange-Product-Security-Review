import io
import os
import pytest
from app import app


@pytest.fixture
def client(tmp_path):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test.sqlite"),
        UPLOAD_FOLDER=str(uploads),
    )
    return app.test_client()


def login_admin(client):
    return client.post(
        "/login",
        data={"identity": "admin", "password": "AdminPass!2026"},
    )


def new_challenge(client, filename, content=b"hello"):
    return client.post(
        "/manage/new",
        data={
            "title": "T",
            "category": "Web",
            "description": "d",
            "points": "100",
            "flag": "flag{x}",
            "hint": "h",
            "file": (io.BytesIO(content), filename),
        },
        content_type="multipart/form-data",
    )


def test_html_upload_is_rejected(client):
    login_admin(client)
    new_challenge(client, "evil.html", b"<script>alert(1)</script>")
    assert not os.path.exists(os.path.join(app.config["UPLOAD_FOLDER"], "evil.html"))


def test_allowed_txt_upload_still_works(client):
    login_admin(client)
    new_challenge(client, "notes.txt", b"plain text")
    assert os.path.exists(os.path.join(app.config["UPLOAD_FOLDER"], "notes.txt"))