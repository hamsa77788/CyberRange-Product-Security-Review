import sqlite3

import pytest

from app import app, setup

MAYA_ID = 2
CHALLENGE_ID = 1
FLAG = "flag{cookie_crumbs}"


@pytest.fixture
def client(tmp_path):
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test.sqlite"),
    )
    with app.app_context():
        setup()
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = MAYA_ID
        sess["role"] = "player"
    return client


def query(sql, params=()):
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def test_correct_flag_submitted_twice_awards_points_once(client):
    client.post(f"/submit/{CHALLENGE_ID}", data={"flag": FLAG})
    client.post(f"/submit/{CHALLENGE_ID}", data={"flag": FLAG})
    solves = query(
        "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=?",
        (CHALLENGE_ID,),
    )[0][0]
    assert solves == 1


def test_leaderboard_score_not_inflated_by_repeat_submissions(client):
    for _ in range(3):
        client.post(f"/submit/{CHALLENGE_ID}", data={"flag": FLAG})
    total = query(
        "SELECT COALESCE(SUM(points_awarded),0) FROM solves WHERE team_id=1"
    )[0][0]
    assert total == 100


def test_first_correct_solve_is_still_awarded(client):
    client.post(f"/submit/{CHALLENGE_ID}", data={"flag": FLAG})
    solves = query(
        "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=?",
        (CHALLENGE_ID,),
    )[0][0]
    assert solves == 1