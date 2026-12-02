from sqlalchemy import select

from payflow_lab.models import User

GOOD = {"business_name": "Demo Shop", "email": "owner@example.com", "password": "correct horse 42"}


def register(client):
    return client.post("/auth/register", json=GOOD)


def login(client, password=GOOD["password"], email=GOOD["email"]):
    return client.post("/auth/login", json={"email": email, "password": password})


def test_register_then_login_then_me(client):
    c, _ = client
    assert register(c).status_code == 201
    assert login(c).status_code == 200
    me = c.get("/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == GOOD["email"]


def test_password_is_stored_as_argon2_hash_not_plain_text(client):
    c, Session = client
    register(c)
    with Session() as db:
        user = db.scalar(select(User))
    assert GOOD["password"] not in user.password_hash
    assert user.password_hash.startswith("$argon2id$")


def test_short_password_is_rejected(client):
    c, _ = client
    weak = {**GOOD, "password": "short"}
    assert c.post("/auth/register", json=weak).status_code == 422


def test_duplicate_email_is_rejected(client):
    c, _ = client
    register(c)
    assert register(c).status_code == 409


def test_wrong_password_and_unknown_email_give_the_same_error(client):
    c, _ = client
    register(c)
    wrong_pw = login(c, password="wrong password!!")
    no_user = login(c, email="nobody@example.com")
    assert wrong_pw.status_code == no_user.status_code == 401
    assert wrong_pw.json() == no_user.json()


def test_account_locks_after_five_failures(client):
    c, _ = client
    register(c)
    for _ in range(5):
        assert login(c, password="wrong password!!").status_code == 401
    # even the right password is refused while locked
    assert login(c).status_code == 423


def test_me_requires_login_and_logout_ends_session(client):
    c, _ = client
    assert c.get("/auth/me").status_code == 401
    register(c)
    login(c)
    assert c.post("/auth/logout").status_code == 200
    assert c.get("/auth/me").status_code == 401


def test_session_cookie_is_httponly(client):
    c, _ = client
    register(c)
    cookie_header = login(c).headers["set-cookie"].lower()
    assert "httponly" in cookie_header
    assert "samesite=lax" in cookie_header
