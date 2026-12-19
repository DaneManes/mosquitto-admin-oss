# Migrating from Dynamic Security (Cedalo Management Center / Bunker-M)

If you are switching an existing `eclipse-mosquitto:2` broker from `mosquitto_dynamic_security.so` (`dynamic-security.json`) to `password_file` + `acl_file`, you do **not** need to reset passwords on remote IoT devices.

Mosquitto's Dynamic Security plugin stores PBKDF2-SHA512 hashes (`iterations`, `salt`, `password`) using the exact same algorithm as Mosquitto's `$7$<iterations>$<salt>$<hash>` `passwd` format.

## Steps

1. Run the migration script against your `dynamic-security.json` (or `dynamic-security.json.bunkerm` backup):

   ```bash
   python -m scripts.migrate_dynsec /path/to/dynamic-security.json --passwd ./config/passwd --acl ./config/acl
   ```

2. Ensure Linux ownership and strict permissions for Mosquitto (`uid=1883, gid=1883`):

   ```bash
   sudo chown 1883:1883 ./config ./config/passwd ./config/acl ./config/mosquitto.conf
   sudo chmod 0755 ./config
   sudo chmod 0600 ./config/passwd ./config/acl
   sudo chmod 0644 ./config/mosquitto.conf
   ```

3. Update `mosquitto.conf` to remove the `mosquitto_dynamic_security.so` plugin lines and enable:

   ```conf
   password_file /mosquitto/config/passwd
   acl_file /mosquitto/config/acl
   ```

4. Start the stack with `docker compose up -d --build`.
