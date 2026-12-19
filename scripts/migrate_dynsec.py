"""CLI helper to migrate Mosquitto dynamic-security.json clients to passwd + acl."""

from __future__ import annotations

import argparse
from pathlib import Path

from app.mosquitto_files import migrate_from_dynamic_security


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Migrate PBKDF2-SHA512 clients from dynamic-security.json to passwd + acl."
    )
    parser.add_argument("dynsec_json", type=Path, help="Path to dynamic-security.json")
    parser.add_argument(
        "--passwd", type=Path, default=Path("config/passwd"), help="Output passwd file"
    )
    parser.add_argument(
        "--acl", type=Path, default=Path("config/acl"), help="Output acl file"
    )
    args = parser.parse_args()

    migrated = migrate_from_dynamic_security(args.dynsec_json, args.passwd, args.acl)
    print(f"Migrated {len(migrated)} client(s): {', '.join(migrated)}")


if __name__ == "__main__":
    main()
