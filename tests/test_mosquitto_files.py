"""Unit tests for Mosquitto passwd and acl file management."""

import json
from pathlib import Path

import pytest

from app.mosquitto_files import (
    AclDocument,
    AclRule,
    apply_initial_acl,
    bootstrap_mosquitto_files,
    delete_passwd_user,
    hash_mosquitto_password,
    migrate_from_dynamic_security,
    parse_acl,
    read_passwd_entries,
    read_passwd_users,
    serialize_acl,
    upsert_passwd_user,
    verify_mosquitto_password,
    write_acl,
)


def test_password_hash_and_verify() -> None:
    encoded = hash_mosquitto_password("super-secret-123")
    assert encoded.startswith("$7$101$")
    assert verify_mosquitto_password("super-secret-123", encoded)
    assert not verify_mosquitto_password("wrong-password", encoded)


def test_passwd_crud(tmp_path: Path) -> None:
    passwd = tmp_path / "passwd"
    assert read_passwd_users(passwd) == []

    assert upsert_passwd_user(passwd, "homeassistant", "pass1") is True
    assert upsert_passwd_user(passwd, "zigbee2mqtt", "pass2") is True
    assert read_passwd_users(passwd) == ["homeassistant", "zigbee2mqtt"]

    assert upsert_passwd_user(passwd, "homeassistant", "newpass") is False
    assert delete_passwd_user(passwd, "zigbee2mqtt") is True
    assert delete_passwd_user(passwd, "missing") is False
    assert read_passwd_users(passwd) == ["homeassistant"]


def test_invalid_username_rejected(tmp_path: Path) -> None:
    passwd = tmp_path / "passwd"
    with pytest.raises(ValueError):
        upsert_passwd_user(passwd, "bad:user", "pass")
    with pytest.raises(ValueError):
        upsert_passwd_user(passwd, "bad user", "pass")


def test_acl_round_trip(tmp_path: Path) -> None:
    acl_path = tmp_path / "acl"
    doc = AclDocument(
        global_rules=[AclRule(access="read", topic="$SYS/broker/version")],
        user_rules={
            "homeassistant": [AclRule(access="readwrite", topic="#")],
            "sensor": [
                AclRule(access="write", topic="sensors/+/state"),
                AclRule(access="deny", topic="admin/#"),
            ],
        },
        pattern_rules=[AclRule(access="readwrite", topic="devices/%u/#")],
    )
    write_acl(acl_path, doc)
    parsed = parse_acl(acl_path)
    assert serialize_acl(parsed) == serialize_acl(doc)
    assert parsed.user_rules["homeassistant"][0].topic == "#"
    assert len(parsed.user_rules["sensor"]) == 2


def test_migrate_from_dynamic_security(tmp_path: Path) -> None:
    encoded = hash_mosquitto_password("device-secret")
    _, _, iters, salt, pw_hash = encoded.split("$")
    dynsec = tmp_path / "dynamic-security.json"
    dynsec.write_text(
        json.dumps(
            {
                "defaultACLAccess": {
                    "publishClientSend": True,
                    "subscribe": True,
                },
                "clients": [
                    {
                        "username": "CerboGX",
                        "iterations": int(iters),
                        "salt": salt,
                        "password": pw_hash,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    passwd = tmp_path / "passwd"
    acl = tmp_path / "acl"
    migrated = migrate_from_dynamic_security(dynsec, passwd, acl)
    assert migrated == ["CerboGX"]
    entries = read_passwd_entries(passwd)
    assert verify_mosquitto_password("device-secret", entries["CerboGX"])
    parsed_acl = parse_acl(acl)
    assert parsed_acl.user_rules["CerboGX"][0].access == "readwrite"
    assert parsed_acl.user_rules["CerboGX"][0].topic == "#"


def test_bootstrap_and_initial_acl(tmp_path: Path) -> None:
    passwd = tmp_path / "passwd"
    acl = tmp_path / "acl"
    bootstrap_mosquitto_files(passwd, acl, mqtt_username="monitor", mqtt_password="pw")
    assert passwd.exists()
    assert acl.exists()
    assert read_passwd_users(passwd) == ["monitor"]
    doc = parse_acl(acl)
    assert doc.user_rules["monitor"] == [AclRule(access="read", topic="$SYS/#")]

    assert apply_initial_acl(acl, "sensor1", "user_prefix") is True
    assert apply_initial_acl(acl, "sensor1", "user_prefix") is False
    doc = parse_acl(acl)
    assert doc.user_rules["sensor1"] == [AclRule(access="readwrite", topic="sensor1/#")]
