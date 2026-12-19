"""FastAPI backend and static UI host for mosquitto-admin."""

from __future__ import annotations

import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.responses import FileResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, Field

from app.docker_reload import get_mosquitto_client_activity, reload_mosquitto
from app.mosquitto_files import (
    AclDocument,
    AclRule,
    apply_initial_acl,
    bootstrap_mosquitto_files,
    delete_passwd_user,
    delete_vault_password,
    parse_acl,
    read_passwd_entries,
    read_passwd_users,
    read_vault,
    serialize_acl,
    set_vault_password,
    upsert_passwd_user,
    verify_mosquitto_password,
    write_acl,
)
from app.mqtt_client import BrokerTelemetry

STATIC_DIR = Path(__file__).resolve().parent / "static"
security = HTTPBasic(auto_error=False)


class Settings:
    """Runtime configuration loaded from environment variables."""

    def __init__(self) -> None:
        self.admin_username = os.getenv("ADMIN_USERNAME", "admin")
        self.admin_password = os.getenv("ADMIN_PASSWORD", "")
        self.passwd_file = Path(
            os.getenv("MOSQUITTO_PASSWD_FILE", "/mosquitto/config/passwd")
        )
        self.acl_file = Path(os.getenv("MOSQUITTO_ACL_FILE", "/mosquitto/config/acl"))
        self.vault_file = Path(
            os.getenv("MOSQUITTO_VAULT_FILE", "/mosquitto/config/.passwords.json")
        )
        self.enable_plaintext_vault = os.getenv(
            "ENABLE_PLAINTEXT_VAULT", "false"
        ).lower() in ("1", "true", "yes")
        self.mqtt_host = os.getenv("MQTT_HOST", "mosquitto")
        self.mqtt_port = int(os.getenv("MQTT_PORT", "1883"))
        self.mqtt_username = os.getenv("MQTT_USERNAME", "")
        self.mqtt_password = os.getenv("MQTT_PASSWORD", "")
        self.container_name = os.getenv("MOSQUITTO_CONTAINER_NAME", "mosquitto")
        self.docker_socket_path = os.getenv(
            "DOCKER_SOCKET_PATH", "/var/run/docker.sock"
        )
        self.docker_host = os.getenv("DOCKER_HOST")


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=512)
    initial_acl: str = "readwrite_all"
    reload: bool = True


class PasswordUpdateRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=512)
    reload: bool = True


class AclRuleModel(BaseModel):
    access: str
    topic: str


class AclUpdateRequest(BaseModel):
    global_rules: list[AclRuleModel] = Field(default_factory=list)
    user_rules: dict[str, list[AclRuleModel]] = Field(default_factory=dict)
    pattern_rules: list[AclRuleModel] = Field(default_factory=list)
    reload: bool = True


class InspectorToggleRequest(BaseModel):
    enabled: bool


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory for mosquitto-admin."""
    cfg = settings or Settings()
    telemetry = BrokerTelemetry(
        host=cfg.mqtt_host,
        port=cfg.mqtt_port,
        username=cfg.mqtt_username,
        password=cfg.mqtt_password,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        bootstrap_mosquitto_files(
            cfg.passwd_file,
            cfg.acl_file,
            mqtt_username=cfg.mqtt_username,
            mqtt_password=cfg.mqtt_password,
        )
        telemetry.start()
        try:
            yield
        finally:
            telemetry.stop()

    app = FastAPI(
        title="Mosquitto Admin",
        description="Lightweight configuration and telemetry UI for eclipse-mosquitto:2",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.telemetry = telemetry

    def require_auth(
        credentials: HTTPBasicCredentials | None = Depends(security),
    ) -> str:
        if not cfg.admin_password:
            return "anonymous"
        if credentials is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Basic"},
            )
        user_ok = secrets.compare_digest(
            credentials.username.encode("utf-8"),
            cfg.admin_username.encode("utf-8"),
        )
        pass_ok = secrets.compare_digest(
            credentials.password.encode("utf-8"),
            cfg.admin_password.encode("utf-8"),
        )
        if not (user_ok and pass_ok):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Basic"},
            )
        return credentials.username

    def _maybe_reload(should_reload: bool) -> dict[str, Any]:
        if not should_reload:
            return {"ok": True, "detail": "Reload skipped by request."}
        res = reload_mosquitto(
            container_name=cfg.container_name,
            socket_path=cfg.docker_socket_path,
            docker_host=cfg.docker_host,
        )
        if res.ok:
            telemetry.resubscribe_sys()
        return {"ok": res.ok, "detail": res.detail}

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/", include_in_schema=False)
    def index(_user: str = Depends(require_auth)) -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/status")
    def get_status(_user: str = Depends(require_auth)) -> dict[str, Any]:
        snap = telemetry.snapshot()
        snap["config"] = {
            "passwd_exists": cfg.passwd_file.exists(),
            "acl_exists": cfg.acl_file.exists(),
            "user_count": len(read_passwd_users(cfg.passwd_file)),
            "container_name": cfg.container_name,
            "vault_enabled": cfg.enable_plaintext_vault,
        }
        return snap

    @app.get("/api/users")
    def list_users(_user: str = Depends(require_auth)) -> dict[str, Any]:
        users = read_passwd_users(cfg.passwd_file)
        acl_doc = parse_acl(cfg.acl_file)
        vault = read_vault(cfg.vault_file) if cfg.enable_plaintext_vault else {}
        activity = get_mosquitto_client_activity(
            container_name=cfg.container_name,
            socket_path=cfg.docker_socket_path,
            docker_host=cfg.docker_host,
        )
        return {
            "vault_enabled": cfg.enable_plaintext_vault,
            "users": [
                {
                    "username": name,
                    "acl_count": len(acl_doc.user_rules.get(name, [])),
                    "password": vault.get(name) if cfg.enable_plaintext_vault else None,
                    "has_plaintext": (
                        name in vault if cfg.enable_plaintext_vault else False
                    ),
                    "status": activity.get(name, {}).get("status", "red"),
                    "connected": activity.get(name, {}).get("connected", False),
                    "age_seconds": activity.get(name, {}).get("age_seconds"),
                }
                for name in users
            ],
        }

    @app.post("/api/users", status_code=status.HTTP_201_CREATED)
    def create_or_update_user(
        body: UserCreateRequest, _user: str = Depends(require_auth)
    ) -> dict[str, Any]:
        try:
            created = upsert_passwd_user(cfg.passwd_file, body.username, body.password)
            if cfg.enable_plaintext_vault:
                set_vault_password(cfg.vault_file, body.username, body.password)
            acl_added = False
            if created:
                acl_added = apply_initial_acl(
                    cfg.acl_file, body.username, body.initial_acl
                )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        reload_info = _maybe_reload(body.reload)
        return {
            "username": body.username.strip(),
            "created": created,
            "acl_added": acl_added,
            "reload": reload_info,
        }

    @app.put("/api/users/{username}/password")
    def update_password(
        username: str,
        body: PasswordUpdateRequest,
        _user: str = Depends(require_auth),
    ) -> dict[str, Any]:
        existing = read_passwd_users(cfg.passwd_file)
        if username not in existing:
            raise HTTPException(status_code=404, detail=f"User '{username}' not found.")
        try:
            upsert_passwd_user(cfg.passwd_file, username, body.password)
            if cfg.enable_plaintext_vault:
                set_vault_password(cfg.vault_file, username, body.password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        reload_info = _maybe_reload(body.reload)
        return {"username": username, "updated": True, "reload": reload_info}

    @app.put("/api/users/{username}/vault")
    def record_vault_password(
        username: str,
        body: PasswordUpdateRequest,
        _user: str = Depends(require_auth),
    ) -> dict[str, Any]:
        """Verify a known plaintext password against passwd and store it in the vault."""
        if not cfg.enable_plaintext_vault:
            raise HTTPException(
                status_code=403,
                detail="Plaintext password vault is disabled (set ENABLE_PLAINTEXT_VAULT=true to enable).",
            )
        entries = read_passwd_entries(cfg.passwd_file)
        if username not in entries:
            raise HTTPException(status_code=404, detail=f"User '{username}' not found.")
        if not verify_mosquitto_password(body.password, entries[username]):
            raise HTTPException(
                status_code=400,
                detail="Plaintext password does not match the stored Mosquitto hash.",
            )
        set_vault_password(cfg.vault_file, username, body.password)
        return {"username": username, "recorded": True}

    @app.delete("/api/users/{username}")
    def remove_user(
        username: str, reload: bool = True, _user: str = Depends(require_auth)
    ) -> dict[str, Any]:
        try:
            removed = delete_passwd_user(cfg.passwd_file, username)
            if removed and cfg.enable_plaintext_vault:
                delete_vault_password(cfg.vault_file, username)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not removed:
            raise HTTPException(status_code=404, detail=f"User '{username}' not found.")
        reload_info = _maybe_reload(reload)
        return {"username": username, "deleted": True, "reload": reload_info}

    @app.get("/api/acl")
    def get_acl(_user: str = Depends(require_auth)) -> dict[str, Any]:
        doc = parse_acl(cfg.acl_file)
        return {
            "global_rules": [
                {"access": r.access, "topic": r.topic} for r in doc.global_rules
            ],
            "user_rules": {
                user: [{"access": r.access, "topic": r.topic} for r in rules]
                for user, rules in sorted(doc.user_rules.items())
            },
            "pattern_rules": [
                {"access": r.access, "topic": r.topic} for r in doc.pattern_rules
            ],
            "raw": serialize_acl(doc),
        }

    @app.put("/api/acl")
    def save_acl(
        body: AclUpdateRequest, _user: str = Depends(require_auth)
    ) -> dict[str, Any]:
        try:
            doc = AclDocument(
                global_rules=[
                    AclRule(access=r.access, topic=r.topic) for r in body.global_rules
                ],
                user_rules={
                    user.strip(): [
                        AclRule(access=r.access, topic=r.topic) for r in rules
                    ]
                    for user, rules in body.user_rules.items()
                    if user.strip()
                },
                pattern_rules=[
                    AclRule(access=r.access, topic=r.topic) for r in body.pattern_rules
                ],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        write_acl(cfg.acl_file, doc)
        reload_info = _maybe_reload(body.reload)
        return {"saved": True, "raw": serialize_acl(doc), "reload": reload_info}

    @app.post("/api/reload")
    def trigger_reload(_user: str = Depends(require_auth)) -> dict[str, Any]:
        return _maybe_reload(True)

    @app.get("/api/messages")
    def get_messages(_user: str = Depends(require_auth)) -> dict[str, Any]:
        return telemetry.recent_messages()

    @app.post("/api/messages/toggle")
    def toggle_inspector(
        body: InspectorToggleRequest, _user: str = Depends(require_auth)
    ) -> dict[str, Any]:
        enabled = telemetry.set_inspector_enabled(body.enabled)
        return {"enabled": enabled}

    @app.post("/api/messages/clear")
    def clear_inspector(_user: str = Depends(require_auth)) -> dict[str, str]:
        telemetry.clear_messages()
        return {"status": "cleared"}

    return app


app = create_app()
