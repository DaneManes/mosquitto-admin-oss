"""Lightweight in-memory MQTT client for $SYS/broker/# telemetry and optional topic inspection."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import paho.mqtt.client as mqtt


@dataclass
class InspectorMessage:
    """Single captured MQTT message in the in-memory ring buffer."""

    timestamp: str
    topic: str
    payload: str
    qos: int
    retain: bool


@dataclass
class BrokerTelemetry:
    """Thread-safe in-memory store for Mosquitto $SYS metrics and recent messages."""

    host: str
    port: int
    username: str = ""
    password: str = ""
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _client: mqtt.Client | None = field(default=None, repr=False)
    _connected: bool = False
    _last_error: str | None = None
    _last_message_at: float | None = None
    _sys: dict[str, str] = field(default_factory=dict)
    _inspector_enabled: bool = False
    _messages: deque[InspectorMessage] = field(
        default_factory=lambda: deque(maxlen=100), repr=False
    )

    def start(self) -> None:
        """Start the background paho-mqtt loop without blocking startup."""
        if not self.host:
            return
        client = mqtt.Client(
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
            client_id="mosquitto-admin-monitor",
        )
        if self.username:
            client.username_pw_set(self.username, self.password or None)
        client.reconnect_delay_set(min_delay=2, max_delay=30)
        client.on_connect = self._on_connect
        client.on_disconnect = self._on_disconnect
        client.on_message = self._on_message
        self._client = client
        try:
            client.connect_async(self.host, self.port, keepalive=60)
            client.loop_start()
        except Exception as exc:
            with self._lock:
                self._last_error = str(exc)

    def stop(self) -> None:
        """Cleanly disconnect and stop the background MQTT loop."""
        if self._client is not None:
            try:
                self._client.loop_stop()
                self._client.disconnect()
            except Exception:
                pass
            self._client = None

    def _on_connect(
        self,
        client: mqtt.Client,
        userdata: Any,
        flags: Any,
        reason_code: mqtt.ReasonCode,
        properties: Any = None,
    ) -> None:
        with self._lock:
            if reason_code == 0:
                self._connected = True
                self._last_error = None
            else:
                self._connected = False
                self._last_error = f"Connect refused: {reason_code}"
                return
            inspector_enabled = self._inspector_enabled

        client.subscribe("$SYS/broker/#", qos=0)
        if inspector_enabled:
            client.subscribe("#", qos=0)

    def _on_disconnect(
        self,
        client: mqtt.Client,
        userdata: Any,
        disconnect_flags: Any,
        reason_code: mqtt.ReasonCode,
        properties: Any = None,
    ) -> None:
        with self._lock:
            self._connected = False
            if reason_code != 0:
                self._last_error = f"Disconnected: {reason_code}"

    def _on_message(
        self,
        client: mqtt.Client,
        userdata: Any,
        msg: mqtt.MQTTMessage,
    ) -> None:
        topic = msg.topic
        try:
            payload = msg.payload.decode("utf-8", errors="replace")
        except Exception:
            payload = repr(msg.payload)

        now = time.time()
        if topic.startswith("$SYS/broker/"):
            key = topic.removeprefix("$SYS/broker/")
            with self._lock:
                self._sys[key] = payload
                self._last_message_at = now
            return

        with self._lock:
            if not self._inspector_enabled:
                return
            preview = payload if len(payload) <= 512 else payload[:512] + "…"
            self._messages.appendleft(
                InspectorMessage(
                    timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    topic=topic,
                    payload=preview,
                    qos=msg.qos,
                    retain=bool(msg.retain),
                )
            )

    def set_inspector_enabled(self, enabled: bool) -> bool:
        """Enable or disable live '#' topic subscription."""
        with self._lock:
            self._inspector_enabled = enabled
            if not enabled:
                self._messages.clear()
            client = self._client
            connected = self._connected

        if client is not None and connected:
            if enabled:
                client.subscribe("#", qos=0)
            else:
                client.unsubscribe("#")
        return enabled

    def clear_messages(self) -> None:
        """Clear captured inspector messages."""
        with self._lock:
            self._messages.clear()

    def resubscribe_sys(self) -> None:
        """Re-subscribe to $SYS/broker/# so retained metrics refresh after SIGHUP."""
        with self._lock:
            client = self._client
            connected = self._connected
        if client is not None and connected:
            client.unsubscribe("$SYS/broker/#")
            client.subscribe("$SYS/broker/#", qos=0)

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of broker health and $SYS metrics."""
        with self._lock:
            return {
                "connected": self._connected,
                "broker": f"{self.host}:{self.port}" if self.host else None,
                "last_error": self._last_error,
                "last_message_at": self._last_message_at,
                "inspector_enabled": self._inspector_enabled,
                "sys": dict(self._sys),
            }

    def recent_messages(self) -> dict[str, Any]:
        """Return inspector state and captured messages."""
        with self._lock:
            return {
                "enabled": self._inspector_enabled,
                "messages": [
                    {
                        "timestamp": m.timestamp,
                        "topic": m.topic,
                        "payload": m.payload,
                        "qos": m.qos,
                        "retain": m.retain,
                    }
                    for m in self._messages
                ],
            }
