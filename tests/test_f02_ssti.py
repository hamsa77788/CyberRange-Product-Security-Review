
from app import app, db


def test_competition_description_does_not_execute_jinja(tmp_path, monkeypatch):
    # Use a separate temporary database for this test
    monkeypatch.setitem(
        app.config,
        "DATABASE",
        str(tmp_path / "test.sqlite")
    )

    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret"
    )

    client = app.test_client()

    # Initialize the isolated database
    client.get("/login")

    payload = "{{ 7 * 7 }}"

    with client.session_transaction() as session:
        session["user_id"] = 2
        session["role"] = "player"

    with app.app_context():
        conn = db()
        conn.execute(
            "UPDATE challenges SET description=? WHERE id=1",
            (payload,)
        )
        conn.commit()

    response = client.get("/competition/1")

    assert response.status_code == 200
    assert b"{{ 7 * 7 }}" in response.data
    assert b">49<" not in response.data
