import time

from fastapi.testclient import TestClient

from src.api.auth import ApiCredential, AuthService, InMemoryCredentialStore
from src.api.server import create_app


def make_client(*credentials):
    store = InMemoryCredentialStore()
    for credential in credentials:
        store.put(credential)
    return TestClient(create_app({"auth_service": AuthService(store)}))


def credential(
    token="valid-token",
    scopes=None,
    roles=None,
    expires_at=None,
    revoked=False,
    disabled=False,
):
    return ApiCredential(
        token=token,
        subject=f"user-{token}",
        workspace_id="workspace-1",
        scopes=set(scopes or {"tasks:monitor"}),
        roles=set(roles or {"workspace:operator"}),
        expires_at=expires_at,
        revoked=revoked,
        disabled=disabled,
    )


def monitor(client, token=None, headers=None, cookies=None):
    request_headers = headers or {}
    if token is not None:
        request_headers["Authorization"] = f"Bearer {token}"
    return client.get("/api/v2/tasks/task-1/monitor", headers=request_headers, cookies=cookies)


def test_task_monitor_denies_anonymous_principal():
    client = make_client(credential())
    response = monitor(client)
    assert response.status_code == 401


def test_task_monitor_denies_stale_unknown_api_key():
    client = make_client(credential())
    response = monitor(client, "stale-token")
    assert response.status_code == 401


def test_task_monitor_denies_stale_unknown_api_key_with_trailing_slash():
    client = make_client(credential())
    response = client.get("/api/v2/tasks/task-1/monitor/", headers={"Authorization": "Bearer stale-token"})
    assert response.status_code == 401


def test_task_monitor_denies_malformed_bearer_header():
    client = make_client(credential())
    response = monitor(client, headers={"Authorization": "Bearer "})
    assert response.status_code == 401


def test_task_monitor_denies_revoked_api_key():
    client = make_client(credential("revoked-token", revoked=True))
    response = monitor(client, "revoked-token")
    assert response.status_code == 401


def test_task_monitor_denies_disabled_api_key():
    client = make_client(credential("disabled-token", disabled=True))
    response = monitor(client, "disabled-token")
    assert response.status_code == 401


def test_task_monitor_denies_expired_api_key():
    client = make_client(credential("expired-token", expires_at=time.time() - 1))
    response = monitor(client, "expired-token")
    assert response.status_code == 401


def test_task_monitor_denies_insufficient_scope():
    client = make_client(credential("wrong-scope-token", scopes={"agents:read"}))
    response = monitor(client, "wrong-scope-token")
    assert response.status_code == 403


def test_task_monitor_denies_missing_workspace_role():
    client = make_client(credential("wrong-role-token", roles={"workspace:viewer"}))
    response = monitor(client, "wrong-role-token")
    assert response.status_code == 403


def test_task_monitor_allows_authorized_api_key():
    client = make_client(credential())
    response = monitor(client, "valid-token")
    assert response.status_code == 200
    assert response.json()["data"]["task_id"] == "task-1"
    assert response.json()["meta"]["subject"] == "user-valid-token"


def test_task_monitor_allows_authorized_browser_session():
    client = make_client(credential("session-token"))
    client.cookies.set("ao_session", "session-token")
    response = monitor(client)
    assert response.status_code == 200
    assert response.json()["meta"]["subject"] == "user-session-token"


def test_task_monitor_allows_authorized_x_api_key_client():
    client = make_client(credential("api-key-token"))
    response = monitor(client, headers={"X-API-Key": "api-key-token"})
    assert response.status_code == 200
    assert response.json()["meta"]["subject"] == "user-api-key-token"


def test_non_monitor_routes_preserve_existing_bearer_check():
    client = make_client(credential())
    response = client.get("/api/v2/agents", headers={"Authorization": "Bearer any-token"})
    assert response.status_code == 200


def test_non_monitor_routes_still_require_bearer_header():
    client = make_client(credential())
    response = client.get("/api/v2/agents")
    assert response.status_code == 401
