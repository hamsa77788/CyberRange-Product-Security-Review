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
    return client.post("/login", data={"identity": username, "password": password})


def submit_flag(client, challenge_id, flag):
    return client.post(f"/submit/{challenge_id}", data={"flag": flag})


def test_user_cannot_read_other_teams_activity(client):
    # omar (team 2) submits a flag so team 2 has activity
    login(client, "omar", "OmarPass!2026")
    submit_flag(client, 1, "flag{cookie_crumbs}")
    client.get("/logout")

    # maya (team 1) tries to read team 2's activity
    login(client, "maya", "MayaPass!2026")
    response = client.get("/api/team/2/activity")
    assert response.status_code == 403
    assert b"flag{cookie_crumbs}" not in response.data


def test_member_can_read_own_team_activity(client):
    login(client, "omar", "OmarPass!2026")
    submit_flag(client, 1, "flag{cookie_crumbs}")
    response = client.get("/api/team/2/activity")
    assert response.status_code == 200