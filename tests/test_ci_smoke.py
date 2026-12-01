
import os

# Provide a test secret when running outside the normal application.
os.environ.setdefault("JWT_SECRET_KEY", "bugflow-ci-test-secret")

from app import app

import pytest


@pytest.fixture
def client():
    app.config["TESTING"] = True

    with app.test_client() as test_client:
        yield test_client


def test_home_page_loads(client):
    response = client.get("/")

    assert response.status_code == 200


def test_profile_requires_authentication(client):
    response = client.get("/api/profile")

    assert response.status_code == 401
