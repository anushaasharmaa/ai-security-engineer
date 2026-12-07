"""Intended behaviour of the demo app.

These must pass on the original code AND on any remediated version: a fix that
breaks them changed what the application does, not just how safely it does it.
"""


def test_user_lookup_returns_the_matching_user(client):
    body = client.get("/user", query_string={"username": "alice"}).get_data(as_text=True)
    assert "alice" in body and "bob" not in body


def test_search_matches_partial_names(client):
    body = client.get("/search", query_string={"q": "lamp"}).get_data(as_text=True)
    assert "desk lamp" in body and "laptop" not in body


def test_ping_runs_one_ping_for_the_host(client, commands):
    response = client.get("/ping", query_string={"host": "localhost"})
    assert response.status_code == 200 and response.get_data(as_text=True) == "done"
    assert len(commands.calls) == 1
    assert "localhost" in str(commands.calls[0][1]) + str(commands.calls[0][2])


def test_lookup_returns_resolver_output(client, commands):
    response = client.get("/lookup", query_string={"domain": "example.com"})
    assert response.status_code == 200
    assert "192.0.2.10" in response.get_data(as_text=True)
    assert "example.com" in str(commands.calls[0][1]) + str(commands.calls[0][2])


def test_calc_evaluates_arithmetic(client):
    assert client.get("/calc", query_string={"expr": "2*(3+4)"}).get_data(as_text=True) == "14"
    assert client.get("/calc", query_string={"expr": "10/4"}).get_data(as_text=True) == "2.5"


def test_greet_says_hello(client):
    body = client.get("/greet", query_string={"name": "Bob"}).get_data(as_text=True)
    assert "Hello Bob" in body


def test_hash_password_returns_distinct_strings(app_module):
    first = app_module.hash_password("correct horse")
    assert isinstance(first, str) and first
    assert first != app_module.hash_password("battery staple")
