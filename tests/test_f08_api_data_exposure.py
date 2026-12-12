import pytest
from app import app


@pytest.fixture
def client(tmp_path):
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test.sqlite"),
    )
    return app.test_client()


def login(client):
    return client.post(
        "/login",
        data={"identity": "maya", "password": "MayaPass!2026"},
    )


def test_api_challenge_hides_sensitive_fields(client):
    login(client)
    response = client.get("/api/challenge/1")
    assert response.status_code == 200
    data = response.get_json()
    assert "flag_hash" not in data
    assert "hint" not in data
    assert "is_published" not in data


def test_api_challenge_still_returns_public_fields(client):
    login(client)
    data = client.get("/api/challenge/1").get_json()
    for field in ("id", "title", "category", "description", "points"):
        assert field in data