# Mosquitto Admin

A lightweight, single-container web UI and FastAPI backend for managing `eclipse-mosquitto:2` using plain `passwd` and `acl` files—no Dynamic Security (`$CONTROL`) or external database required.

## Why This Exists

- **Plaintext config files, zero lock-in:** Manages standard `/mosquitto/config/passwd` (PBKDF2-SHA512 `$7$101$`) and `/mosquitto/config/acl` atomically with `1883:1883` ownership and `0600` permissions.
- **One-step device onboarding:** Create an MQTT user and assign an initial ACL (`readwrite #`, `<user>/#`, `read #`, or manual) in one action.
- **Zero-downtime reloads:** Sends `SIGHUP` to the Mosquitto container via `/var/run/docker.sock` (or a Docker socket proxy) so active TCP sessions stay connected.
- **Live telemetry & client status:** Subscribes to `$SYS/broker/#` for broker metrics, inspects `#` traffic in memory on demand, and shows per-user green/yellow/red connection status dots from Mosquitto container logs.
- **Safe defaults:** Auto-bootstraps `passwd`, `acl`, and the `$SYS` monitor user on first boot; keeps plaintext password retention (`ENABLE_PLAINTEXT_VAULT`) **off** by default.

## UI Screenshots

### Overview & `$SYS` Telemetry
![Mosquitto Admin Overview](docs/screenshots/overview.png)

### Users, Initial ACLs & Live Status Dots
![Mosquitto Admin Users](docs/screenshots/users.png)

### Topic ACLs & Live Preview
![Mosquitto Admin Topic ACLs](docs/screenshots/topic-acls.png)

## Quick Start

1. Copy the example config and environment files:

   ```bash
   mkdir -p config data log
   cp mosquitto.conf.example config/mosquitto.conf
   cp docker-compose.example.yaml docker-compose.yaml
   cp .env.example .env
   ```

2. Edit `.env` to set `ADMIN_PASSWORD` and `MQTT_PASSWORD` (used by `mosquitto-admin` to subscribe to `$SYS/broker/#`).

3. Start the stack:

   ```bash
   docker compose up -d --build
   ```

4. Open `http://<your-host>:8088` and sign in with `ADMIN_USERNAME` / `ADMIN_PASSWORD`.

> **Note on Linux/NAS permissions:** Mosquitto runs as `uid=1883, gid=1883`. Ensure `./config` is `0755` (`1883:1883`) and avoid creating `passwd`/`acl` over SMB shares with restrictive extended ACLs.

## Managing Clients & ACLs

- **Adding a device:** Open **Users**, enter a username and password, choose an **Initial ACL** preset (e.g., `Full access (readwrite #)` or `User prefix (<user>/#)`), and click **Save User**.
- **Fine-grained ACLs:** Open **Topic ACLs** to add `read`, `write`, `readwrite`, or `deny` rules using `+` (single-level) and `#` (multi-level) wildcards.
- **`$SYS` topics:** In MQTT, `#` does *not* match `$`-prefixed system topics. Monitoring accounts need an explicit `read $SYS/#` rule (seeded automatically on first boot when `MQTT_USERNAME` is set).
- **Status indicators:**
  - **Green:** Connected now or last seen `< 1m` ago
  - **Yellow:** Disconnected `1–5m` ago
  - **Red:** Last seen `> 5m` ago or not in recent logs

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `ADMIN_USERNAME` | `admin` | HTTP Basic Auth username |
| `ADMIN_PASSWORD` | `""` | HTTP Basic Auth password (empty disables UI auth) |
| `MQTT_HOST` | `mosquitto` | Broker hostname |
| `MQTT_PORT` | `1883` | Broker port |
| `MQTT_USERNAME` | `""` | Monitor MQTT username (auto-seeded with `read $SYS/#` on first boot) |
| `MQTT_PASSWORD` | `""` | Monitor MQTT password |
| `MOSQUITTO_PASSWD_FILE` | `/mosquitto/config/passwd` | Path to `passwd` file |
| `MOSQUITTO_ACL_FILE` | `/mosquitto/config/acl` | Path to `acl` file |
| `ENABLE_PLAINTEXT_VAULT` | `false` | Opt-in local `.passwords.json` plaintext display in Users tab |
| `MOSQUITTO_VAULT_FILE` | `/mosquitto/config/.passwords.json` | Path to opt-in plaintext vault |
| `MOSQUITTO_CONTAINER_NAME` | `mosquitto` | Target container for `SIGHUP` and log status |
| `DOCKER_SOCKET_PATH` | `/var/run/docker.sock` | Docker socket path |
| `DOCKER_HOST` | `""` | Optional TCP Docker socket proxy (e.g. `tcp://docker-socket-proxy:2375`) |

## Migrating from Dynamic Security (Bunker-M / Cedalo)

See [docs/migration-from-dynamic-security.md](docs/migration-from-dynamic-security.md) for migrating existing PBKDF2-SHA512 hashes from `dynamic-security.json` without resetting remote device passwords.

## Local Development & Testing

```bash
uv run --with fastapi --with uvicorn --with "paho-mqtt>=2.1.0" --with httpx --with pytest python -m pytest -v
```
