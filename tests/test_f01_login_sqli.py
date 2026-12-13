from app import app, setup


def test_login_rejects_sql_injection(tmp_path, monkeypatch):
    # Use a separate temporary database so the real app database is untouched.
    test_db = tmp_path / "test.sqlite"
    monkeypatch.setitem(app.config, "DATABASE", str(test_db))
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "SECRET_KEY", "test-only-secret")

    # Initialize the temporary database.
    with app.app_context():
        setup()

    client = app.test_client()
    response = client.post(
        "/login",
        data={
            "identity": "' OR username='admin' -- ",
            "password": "AdminPass!2026",
        },
        follow_redirects=False,
    )

    # The injected identity must not authenticate.
    assert response.status_code == 200
    assert b"Invalid credentials" in response.data
    with client.session_transaction() as session:
        assert "user_id" not in session