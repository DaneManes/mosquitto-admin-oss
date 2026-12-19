"""Trigger zero-downtime Mosquitto reloads and inspect client activity via Docker Engine API."""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

logger = logging.getLogger("uvicorn.error")

CONNECT_RE = re.compile(
    r"^(\d+):\s+New client connected from .+? as (\S+) \([^)]*u'([^']+)'\)\."
)
DISCONNECT_RE = re.compile(r"^(\d+):\s+Client (\S+) .*disconnected")


@dataclass
class ReloadResult:
    """Result of a Mosquitto SIGHUP reload attempt."""

    ok: bool
    detail: str


def _docker_client(socket_path: str, docker_host: str | None) -> httpx.Client | None:
    """Create an httpx.Client configured for Docker Engine API, or None if unavailable."""
    if docker_host:
        base_url = docker_host.replace("tcp://", "http://").rstrip("/")
        return httpx.Client(base_url=base_url, timeout=5.0)
    if not Path(socket_path).exists():
        return None
    transport = httpx.HTTPTransport(uds=socket_path)
    return httpx.Client(transport=transport, base_url="http://docker", timeout=5.0)


def reload_mosquitto(
    container_name: str = "mosquitto",
    socket_path: str = "/var/run/docker.sock",
    docker_host: str | None = None,
) -> ReloadResult:
    """Send SIGHUP to the Mosquitto container via Docker socket or TCP proxy."""
    endpoint = f"/containers/{container_name}/kill?signal=HUP"
    try:
        client = _docker_client(socket_path, docker_host)
        if client is None:
            return ReloadResult(
                ok=False,
                detail=f"Docker socket not found at {socket_path}; config saved but SIGHUP skipped.",
            )
        with client:
            resp = client.post(endpoint)

        if resp.status_code in (200, 204):
            return ReloadResult(
                ok=True,
                detail=f"Sent SIGHUP to container '{container_name}'.",
            )
        return ReloadResult(
            ok=False,
            detail=f"Docker API returned {resp.status_code}: {resp.text.strip()}",
        )
    except Exception as exc:
        return ReloadResult(
            ok=False,
            detail=f"Failed to signal '{container_name}': {exc}",
        )


def decode_docker_log_stream(raw: bytes) -> str:
    """Decode Docker multiplexed log stream (8-byte headers) or plain text logs."""
    if len(raw) < 8 or raw[0] not in (1, 2) or raw[1:4] != b"\x00\x00\x00":
        return raw.decode("utf-8", errors="replace")

    chunks: list[bytes] = []
    pos = 0
    total = len(raw)
    while pos + 8 <= total:
        stream_type = raw[pos]
        if stream_type not in (0, 1, 2) or raw[pos + 1 : pos + 4] != b"\x00\x00\x00":
            chunks.append(raw[pos:])
            break
        size = int.from_bytes(raw[pos + 4 : pos + 8], "big")
        pos += 8
        chunks.append(raw[pos : pos + size])
        pos += size
    return b"".join(chunks).decode("utf-8", errors="replace")


def parse_mosquitto_activity(
    log_text: str, now: float | None = None
) -> dict[str, dict[str, object]]:
    """Compute per-username connection status ('green', 'yellow', 'red') from Mosquitto logs."""
    current_time = now if now is not None else time.time()
    active_by_client_id: dict[str, str] = {}
    last_seen: dict[str, float] = {}

    for line in log_text.splitlines():
        line = line.strip()
        if not line:
            continue
        m_conn = CONNECT_RE.match(line)
        if m_conn:
            ts = float(m_conn.group(1))
            client_id = m_conn.group(2)
            username = m_conn.group(3)
            active_by_client_id[client_id] = username
            last_seen[username] = max(last_seen.get(username, 0.0), ts)
            continue

        m_disc = DISCONNECT_RE.match(line)
        if m_disc:
            ts = float(m_disc.group(1))
            client_id = m_disc.group(2)
            username = active_by_client_id.pop(client_id, None)
            if username:
                last_seen[username] = max(last_seen.get(username, 0.0), ts)

    active_users = set(active_by_client_id.values())
    result: dict[str, dict[str, object]] = {}
    for username in set(last_seen.keys()) | active_users:
        if username in active_users:
            result[username] = {"status": "green", "connected": True, "age_seconds": 0}
            continue
        age = max(0, int(current_time - last_seen[username]))
        if age <= 60:
            status = "green"
        elif age <= 300:
            status = "yellow"
        else:
            status = "red"
        result[username] = {"status": status, "connected": False, "age_seconds": age}
    return result


def get_mosquitto_client_activity(
    container_name: str = "mosquitto",
    socket_path: str = "/var/run/docker.sock",
    docker_host: str | None = None,
) -> dict[str, dict[str, object]]:
    """Fetch recent Mosquitto container logs and return per-user connection status."""
    try:
        client = _docker_client(socket_path, docker_host)
        if client is None:
            logger.warning("Docker socket not found at %s for activity check", socket_path)
            return {}
        with client:
            resp = client.get(
                f"/containers/{container_name}/logs",
                params={"stdout": "true", "stderr": "true", "tail": "2000"},
            )
        if resp.status_code != 200:
            logger.warning(
                "Docker logs API returned %s for %s: %s",
                resp.status_code,
                container_name,
                resp.text[:200],
            )
            return {}
        decoded = decode_docker_log_stream(resp.content)
        return parse_mosquitto_activity(decoded)
    except Exception as exc:
        logger.warning("Failed to fetch Mosquitto logs for activity: %s", exc)
        return {}
