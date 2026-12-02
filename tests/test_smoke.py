from app import app


def test_login_page_loads():
    app.config.update(TESTING=True, SECRET_KEY='test-only-secret')
    client = app.test_client()
    response = client.get('/login')
    assert response.status_code == 200
