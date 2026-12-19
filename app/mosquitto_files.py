"""Pure-Python management for Mosquitto passwd and acl configuration files."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

PBKDF2_ITERATIONS = 101
SALT_LENGTH = 12
MOSQUITTO_UID = 1883
MOSQUITTO_GID = 1883
VALID_ACL_ACCESS = {"read", "write", "readwrite", "deny"}
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


@dataclass
class AclRule:
    """Single Mosquitto ACL topic or pattern rule."""

    access: str
    topic: str

    def __post_init__(self) -> None:
        self.access = self.access.strip().lower()
        self.topic = self.topic.strip()
        if self.access not in VALID_ACL_ACCESS:
            raise ValueError(f"Invalid ACL access mode: {self.access!r}")
        if not self.topic or "\n" in self.topic or "\r" in self.topic:
            raise ValueError(f"Invalid ACL topic pattern: {self.topic!r}")


@dataclass
class AclDocument:
    """Structured representation of a Mosquitto ACL file."""

    global_rules: list[AclRule] = field(default_factory=list)
    user_rules: dict[str, list[AclRule]] = field(default_factory=dict)
    pattern_rules: list[AclRule] = field(default_factory=list)


def validate_username(username: str) -> str:
    """Validate and normalize a Mosquitto username."""
    cleaned = username.strip()
    if not cleaned or not USERNAME_RE.match(cleaned):
        raise ValueError(
            "Username must be non-empty and contain only letters, digits, '.', '_', or '-'."
        )
    return cleaned


def hash_mosquitto_password(password: str, salt: bytes | None = None) -> str:
    """Generate a Mosquitto-compatible PBKDF2-SHA512 ($7$101$) password hash."""
    if not password:
        raise ValueError("Password must not be empty.")
    salt_bytes = salt if salt is not None else os.urandom(SALT_LENGTH)
    digest = hashlib.pbkdf2_hmac(
        "sha512", password.encode("utf-8"), salt_bytes, PBKDF2_ITERATIONS
    )
    salt_b64 = base64.b64encode(salt_bytes).decode("ascii")
    hash_b64 = base64.b64encode(digest).decode("ascii")
    return f"$7${PBKDF2_ITERATIONS}${salt_b64}${hash_b64}"


def verify_mosquitto_password(password: str, encoded: str) -> bool:
    """Verify a plaintext password against a Mosquitto $7$ PBKDF2-SHA512 hash."""
    parts = encoded.split("$")
    if len(parts) != 5 or parts[0] != "" or parts[1] != "7":
        return False
    try:
        iterations = int(parts[2])
        salt_bytes = base64.b64decode(parts[3], validate=True)
        expected_digest = base64.b64decode(parts[4], validate=True)
    except (ValueError, TypeError):
        return False
    actual_digest = hashlib.pbkdf2_hmac(
        "sha512", password.encode("utf-8"), salt_bytes, iterations
    )
    return hmac.compare_digest(actual_digest, expected_digest)


def _atomic_write(path: Path, content: str) -> None:
    """Atomically write text to path and apply Mosquitto 1883:1883 ownership when possible."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        if hasattr(os, "chown"):
            try:
                os.chown(tmp_path, MOSQUITTO_UID, MOSQUITTO_GID)
            except OSError:
                # Non-root containers or local dev environments cannot chown; keep file writable.
                pass
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def read_passwd_entries(path: Path) -> dict[str, str]:
    """Read username -> hash entries from a Mosquitto passwd file."""
    if not path.exists():
        return {}
    entries: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        username, password_hash = line.split(":", 1)
        entries[username.strip()] = password_hash.strip()
    return entries


def read_passwd_users(path: Path) -> list[str]:
    """Return sorted usernames from a Mosquitto passwd file."""
    return sorted(read_passwd_entries(path).keys())


def upsert_passwd_user(path: Path, username: str, password: str) -> bool:
    """Add or update a user in passwd. Returns True if newly created, False if updated."""
    clean_user = validate_username(username)
    entries = read_passwd_entries(path)
    created = clean_user not in entries
    entries[clean_user] = hash_mosquitto_password(password)
    lines = [f"{user}:{entries[user]}" for user in sorted(entries)]
    content = ("\n".join(lines) + "\n") if lines else ""
    _atomic_write(path, content)
    return created


def delete_passwd_user(path: Path, username: str) -> bool:
    """Delete a user from passwd. Returns True if removed, False if not found."""
    clean_user = validate_username(username)
    entries = read_passwd_entries(path)
    if clean_user not in entries:
        return False
    del entries[clean_user]
    lines = [f"{user}:{entries[user]}" for user in sorted(entries)]
    content = ("\n".join(lines) + "\n") if lines else ""
    _atomic_write(path, content)
    return True


def _parse_topic_directive(tokens: list[str]) -> AclRule:
    """Parse ['topic', ... ] or ['pattern', ... ] tokens into an AclRule."""
    if len(tokens) == 2:
        return AclRule(access="readwrite", topic=tokens[1])
    if len(tokens) >= 3 and tokens[1].lower() in VALID_ACL_ACCESS:
        return AclRule(access=tokens[1].lower(), topic=" ".join(tokens[2:]))
    return AclRule(access="readwrite", topic=" ".join(tokens[1:]))


def parse_acl(path: Path) -> AclDocument:
    """Parse a Mosquitto ACL file into structured global, user, and pattern rules."""
    doc = AclDocument()
    if not path.exists():
        return doc

    current_user: str | None = None
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        keyword = tokens[0].lower()
        if keyword == "user" and len(tokens) >= 2:
            current_user = tokens[1]
            doc.user_rules.setdefault(current_user, [])
        elif keyword == "topic" and len(tokens) >= 2:
            rule = _parse_topic_directive(tokens)
            if current_user is None:
                doc.global_rules.append(rule)
            else:
                doc.user_rules.setdefault(current_user, []).append(rule)
        elif keyword == "pattern" and len(tokens) >= 2:
            doc.pattern_rules.append(_parse_topic_directive(tokens))
    return doc


def serialize_acl(doc: AclDocument) -> str:
    """Serialize an AclDocument into clean, human-readable Mosquitto ACL format."""
    sections: list[str] = [
        "# Managed by mosquitto-admin",
        "",
    ]
    if doc.global_rules:
        sections.append("# Global / anonymous rules")
        for rule in doc.global_rules:
            sections.append(f"topic {rule.access} {rule.topic}")
        sections.append("")

    for user in sorted(doc.user_rules):
        rules = doc.user_rules[user]
        if not rules:
            continue
        sections.append(f"user {user}")
        for rule in rules:
            sections.append(f"topic {rule.access} {rule.topic}")
        sections.append("")

    if doc.pattern_rules:
        sections.append("# Pattern rules")
        for rule in doc.pattern_rules:
            sections.append(f"pattern {rule.access} {rule.topic}")
        sections.append("")

    return "\n".join(sections).rstrip() + "\n"


def write_acl(path: Path, doc: AclDocument) -> None:
    """Atomically write an AclDocument to the Mosquitto ACL file."""
    _atomic_write(path, serialize_acl(doc))


def read_vault(path: Path) -> dict[str, str]:
    """Read username -> plaintext password mapping from the local runtime vault."""
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items() if isinstance(v, str)}
    except (json.JSONDecodeError, OSError):
        pass
    return {}


def set_vault_password(path: Path, username: str, password: str) -> None:
    """Store a plaintext password in the local runtime vault."""
    clean_user = validate_username(username)
    vault = read_vault(path)
    vault[clean_user] = password
    _atomic_write(path, json.dumps(dict(sorted(vault.items())), indent=2) + "\n")


def delete_vault_password(path: Path, username: str) -> None:
    """Remove a user's plaintext password from the local runtime vault."""
    clean_user = validate_username(username)
    vault = read_vault(path)
    if clean_user in vault:
        del vault[clean_user]
        _atomic_write(path, json.dumps(dict(sorted(vault.items())), indent=2) + "\n")


def migrate_from_dynamic_security(
    dynsec_path: Path,
    passwd_path: Path,
    acl_path: Path,
) -> list[str]:
    """Migrate PBKDF2-SHA512 client hashes and default ACLs from dynamic-security.json."""
    data = json.loads(dynsec_path.read_text(encoding="utf-8"))
    entries = read_passwd_entries(passwd_path)
    acl_doc = parse_acl(acl_path)

    default_acl = data.get("defaultACLAccess", {})
    can_pub = bool(default_acl.get("publishClientSend", True))
    can_sub = bool(default_acl.get("subscribe", True))
    default_access = (
        "readwrite"
        if (can_pub and can_sub)
        else ("write" if can_pub else ("read" if can_sub else "deny"))
    )

    migrated: list[str] = []
    for client in data.get("clients", []):
        username = client.get("username", "").strip()
        salt = client.get("salt")
        pw_hash = client.get("password")
        iterations = client.get("iterations", PBKDF2_ITERATIONS)
        if not username or not salt or not pw_hash:
            continue
        entries[username] = f"$7${iterations}${salt}${pw_hash}"
        acl_doc.user_rules.setdefault(
            username, [AclRule(access=default_access, topic="#")]
        )
        migrated.append(username)

    lines = [f"{user}:{entries[user]}" for user in sorted(entries)]
    _atomic_write(passwd_path, ("\n".join(lines) + "\n") if lines else "")
    write_acl(acl_path, acl_doc)
    return sorted(migrated)


def apply_initial_acl(acl_path: Path, username: str, preset: str) -> bool:
    """Apply an initial ACL preset for a newly created user. Returns True if modified."""
    clean_user = validate_username(username)
    rule_map = {
        "readwrite_all": AclRule(access="readwrite", topic="#"),
        "user_prefix": AclRule(access="readwrite", topic=f"{clean_user}/#"),
        "read_all": AclRule(access="read", topic="#"),
    }
    if preset == "none":
        return False
    if preset not in rule_map:
        raise ValueError(f"Invalid initial_acl preset: {preset!r}")

    doc = parse_acl(acl_path)
    rules = doc.user_rules.setdefault(clean_user, [])
    target = rule_map[preset]
    if any(r.access == target.access and r.topic == target.topic for r in rules):
        return False
    rules.append(target)
    write_acl(acl_path, doc)
    return True


def bootstrap_mosquitto_files(
    passwd_path: Path,
    acl_path: Path,
    mqtt_username: str = "",
    mqtt_password: str = "",
) -> None:
    """Ensure passwd and acl exist with safe permissions and seed the monitor user if configured."""
    if not passwd_path.exists():
        _atomic_write(passwd_path, "")
    if not acl_path.exists():
        write_acl(acl_path, AclDocument())

    if mqtt_username and mqtt_password:
        clean_user = validate_username(mqtt_username)
        entries = read_passwd_entries(passwd_path)
        if clean_user not in entries:
            upsert_passwd_user(passwd_path, clean_user, mqtt_password)
        doc = parse_acl(acl_path)
        rules = doc.user_rules.setdefault(clean_user, [])
        if not any(r.topic == "$SYS/#" for r in rules):
            rules.append(AclRule(access="read", topic="$SYS/#"))
            write_acl(acl_path, doc)
