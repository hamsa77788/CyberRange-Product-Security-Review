import sqlite3

import pytest

from app import app, setup

ADMIN_ID, MAYA_ID, SARA_ID = 1, 2, 4
PUBLISHED_ID, UNPUBLISHED_ID = 1, 3


@pytest.fixture
def client(tmp_path):
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test.sqlite"),
    )
    with app.app_context():
        setup()
    return app.test_client()


def login_as(client, user_id, role):
    with client.session_transaction() as sess:
        sess["user_id"] = user_id
        sess["role"] = role


def count_submissions(challenge_id):
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        return conn.execute(
            "SELECT COUNT(*) FROM submissions WHERE challenge_id=?",
            (challenge_id,),
        ).fetchone()[0]
    finally:
        conn.close()


def test_player_does_not_see_unpublished_in_competition_list(client):
    login_as(client, MAYA_ID, "player")
    response = client.get("/competition/1")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "Cookie Crumbs" in html
    assert "Team Spirit" not in html
    assert "The Scorekeeper" not in html


def test_player_cannot_open_unpublished_challenge(client):
    login_as(client, MAYA_ID, "player")
    response = client.get(f"/challenge/{UNPUBLISHED_ID}")
    assert response.status_code == 404


def test_player_cannot_submit_to_unpublished_challenge(client):
    login_as(client, MAYA_ID, "player")
    response = client.post(
        f"/submit/{UNPUBLISHED_ID}",
        data={"flag": "flag{teams_need_boundaries}"},
    )
    assert response.status_code == 404
    assert count_submissions(UNPUBLISHED_ID) == 0


def test_player_can_still_open_published_challenge(client):
    login_as(client, MAYA_ID, "player")
    response = client.get(f"/challenge/{PUBLISHED_ID}")
    assert response.status_code == 200


def test_admin_and_author_can_still_see_unpublished(client):
    for user_id, role in [(ADMIN_ID, "admin"), (SARA_ID, "author")]:
        login_as(client, user_id, role)
        listing = client.get("/competition/1")
        assert "Team Spirit" in listing.get_data(as_text=True)
        assert client.get(f"/challenge/{UNPUBLISHED_ID}").status_code == 200