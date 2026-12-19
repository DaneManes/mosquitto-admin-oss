"""API tests for mosquitto-admin FastAPI endpoints."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.main import Settings, create_app


def _make_client(
    tmp_path: Path, admin_password: str = "", enable_vault: bool = False
) -> TestClient:
    cfg = Settings()
    cfg.passwd_file = tmp_path / "passwd"
    cfg.acl_file = tmp_path / "acl"
    cfg.vault_file = tmp_path / ".passwords.json"
    cfg.enable_plaintext_vault = enable_vault
    cfg.mqtt_host = ""  # Disable live broker connection during unit tests
    cfg.admin_username = "admin"
    cfg.admin_password = admin_password
    cfg.docker_socket_path = str(tmp_path / "nonexistent.sock")
    app = create_app(cfg)
    return TestClient(app)


def test_health_open(tmp_path: Path) -> None:
    with _make_client(tmp_path, admin_password="secret") as client:
        resp = client.get("/api/health")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok"}


def test_basic_auth_enforced(tmp_path: Path) -> None:
    with _make_client(tmp_path, admin_password="secret") as client:
        assert client.get("/api/users").status_code == 401
        assert (
            client.get("/api/users", auth=("admin", "wrong")).status_code == 401
        )
        assert (
            client.get("/api/users", auth=("admin", "secret")).status_code == 200
        )


def test_users_and_acl_lifecycle(tmp_path: Path) -> None:
    with _make_client(tmp_path, enable_vault=True) as client:
        res = client.post(
            "/api/users",
            json={
                "username": "homeassistant",
                "password": "pw1",
                "initial_acl": "readwrite_all",
                "reload": False,
            },
        )
        assert res.status_code == 201
        assert res.json()["created"] is True
        assert res.json()["acl_added"] is True

        res = client.put(
            "/api/users/homeassistant/password",
            json={"password": "pw2", "reload": False},
        )
        assert res.status_code == 200

        users_res = client.get("/api/users")
        assert users_res.status_code == 200
        assert users_res.json()["vault_enabled"] is True
        assert users_res.json()["users"] == [
            {
                "username": "homeassistant",
                "acl_count": 1,
                "password": "pw2",
                "has_plaintext": True,
                "status": "red",
                "connected": False,
                "age_seconds": None,
            }
        ]

        # Test vault verification rejects wrong password and accepts matching password
        assert (
            client.put(
                "/api/users/homeassistant/vault", json={"password": "wrong"}
            ).status_code
            == 400
        )
        assert (
            client.put(
                "/api/users/homeassistant/vault", json={"password": "pw2"}
            ).status_code
            == 200
        )

        del_res = client.delete("/api/users/homeassistant?reload=false")
        assert del_res.status_code == 200
        assert client.get("/api/users").json()["users"] == []


def test_vault_disabled_by_default(tmp_path: Path) -> None:
    with _make_client(tmp_path, enable_vault=False) as client:
        client.post(
            "/api/users",
            json={"username": "sensor1", "password": "pw1", "reload": False},
        )
        users_res = client.get("/api/users").json()
        assert users_res["vault_enabled"] is False
        assert users_res["users"][0]["password"] is None
        assert users_res["users"][0]["has_plaintext"] is False
        assert (
            client.put("/api/users/sensor1/vault", json={"password": "pw1"}).status_code
            == 403
        )
