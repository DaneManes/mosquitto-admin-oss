"""Tests for Mosquitto Docker log decoding and client activity status."""

from app.docker_reload import decode_docker_log_stream, parse_mosquitto_activity


def test_decode_multiplexed_docker_stream() -> None:
    line1 = b"1000: New connection from 192.168.1.10:1234 on port 1883.\n"
    line2 = b"1000: New client connected from 192.168.1.10:1234 as c1 (p4, c1, k60, u'ha').\n"
    frame1 = bytes([1, 0, 0, 0]) + len(line1).to_bytes(4, "big") + line1
    frame2 = bytes([2, 0, 0, 0]) + len(line2).to_bytes(4, "big") + line2
    decoded = decode_docker_log_stream(frame1 + frame2)
    assert "as c1 (p4, c1, k60, u'ha')." in decoded


def test_parse_activity_green_yellow_red() -> None:
    logs = "\n".join(
        [
            # Still connected (even if connected 1000s ago -> green)
            "1000: New client connected from 10.0.0.1:1111 as cid1 (p5, c1, k60, u'homeassistant').",
            # Disconnected 30s ago -> green
            "1900: New client connected from 10.0.0.2:2222 as cid2 (p4, c1, k60, u'frigate').",
            "1970: Client cid2 [10.0.0.2:2222] disconnected.",
            # Disconnected 180s ago -> yellow
            "1700: New client connected from 10.0.0.3:3333 as cid3 (p4, c1, k60, u'CerboGX').",
            "1820: Client cid3 [10.0.0.3:3333] disconnected.",
            # Disconnected 600s ago -> red
            "1200: New client connected from 10.0.0.4:4444 as cid4 (p4, c1, k60, u'esp_tank').",
            "1400: Client cid4 [10.0.0.4:4444] disconnected.",
        ]
    )
    activity = parse_mosquitto_activity(logs, now=2000.0)
    assert activity["homeassistant"]["status"] == "green"
    assert activity["homeassistant"]["connected"] is True
    assert activity["frigate"]["status"] == "green"
    assert activity["frigate"]["age_seconds"] == 30
    assert activity["CerboGX"]["status"] == "yellow"
    assert activity["CerboGX"]["age_seconds"] == 180
    assert activity["esp_tank"]["status"] == "red"
    assert activity["esp_tank"]["age_seconds"] == 600
