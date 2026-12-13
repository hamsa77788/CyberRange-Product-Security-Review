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


def login(client, username, password):
    return client.post(
        "/login",
        data={"identity": username, "password": password},
        follow_redirects=False,
    )


def test_player_cannot_escalate_role_via_profile(client):
    login(client, "maya", "MayaPass!2026")

    # Before: a player must not reach /manage
    assert client.get("/manage").status_code == 403

    # Attack: try to promote ourselves to admin
    client.post(
        "/profile",
        data={"email": "maya@cyberrange.local", "role": "admin"},
    )

    # After: still forbidden, so the role did not change
    assert client.get("/manage").status_code == 403


def test_profile_still_updates_email(client):
    login(client, "maya", "MayaPass!2026")
    client.post("/profile", data={"email": "new@cyberrange.local"})
    response = client.get("/profile")
    assert b"new@cyberrange.local" in response.data