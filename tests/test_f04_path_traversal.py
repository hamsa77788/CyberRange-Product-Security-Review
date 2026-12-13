import pytest
from app import app


@pytest.fixture
def client(tmp_path):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    (uploads / "hello.txt").write_text("public challenge file")
    (tmp_path / "secret.txt").write_text("TOP-SECRET-OUTSIDE-UPLOADS")
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test.sqlite"),
        UPLOAD_FOLDER=str(uploads),
    )
    return app.test_client()


def login(client):
    return client.post(
        "/login",
        data={"identity": "maya", "password": "MayaPass!2026"},
    )


def test_path_traversal_is_blocked(client):
    login(client)
    response = client.get("/challenge-file/../secret.txt")
    assert b"TOP-SECRET-OUTSIDE-UPLOADS" not in response.data
    assert response.status_code in (400, 403, 404)


def test_normal_file_download_still_works(client):
    login(client)
    response = client.get("/challenge-file/hello.txt")
    assert response.status_code == 200
    assert b"public challenge file" in response.data