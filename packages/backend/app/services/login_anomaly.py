"""
Login Anomaly Detection & Suspicious Activity Alerts Service for FinMind.
Target path in repo: packages/backend/app/services/login_anomaly.py

Detects:
1. Brute-force / rapid consecutive failed login attempts (IP or account).
2. Unrecognized IP address (first time seen for a user with prior history).
3. Unrecognized User-Agent / device fingerprint.
4. Rapid IP switching (impossible-travel proxy: distinct IP within a short window).

Supports Redis (production) with an automatic thread-safe in-memory fallback
(for unit tests or environments where Redis is unavailable).
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Optional

logger = logging.getLogger("finmind.security.anomaly")


@dataclass
class AnomalyConfig:
    failed_threshold: int = 5
    failed_window_sec: int = 900  # 15 minutes
    rapid_ip_switch_sec: int = 600  # 10 minutes
    history_limit: int = 50
    alert_limit: int = 50
    ttl_sec: int = 60 * 60 * 24 * 30  # 30 days


@dataclass
class SecurityAlert:
    id: str
    user_id: str
    alert_type: str
    severity: str  # "low" | "medium" | "high" | "critical"
    message: str
    ip_address: str
    user_agent: str
    created_at: float
    acknowledged: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class _MemoryStore:
    """Thread-safe fallback store mirroring the minimal Redis operations used."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._lists: dict[str, list[str]] = {}
        self._sets: dict[str, set[str]] = {}
        self._kv: dict[str, tuple[str, Optional[float]]] = {}

    def _is_expired(self, key: str) -> bool:
        item = self._kv.get(key)
        if not item:
            return False
        _, exp = item
        if exp is not None and time.time() > exp:
            self._kv.pop(key, None)
            return True
        return False

    def get(self, key: str) -> Optional[str]:
        with self._lock:
            if self._is_expired(key):
                return None
            item = self._kv.get(key)
            return item[0] if item else None

    def set(self, key: str, value: str, ex: Optional[int] = None) -> None:
        with self._lock:
            exp = (time.time() + ex) if ex else None
            self._kv[key] = (value, exp)

    def delete(self, key: str) -> None:
        with self._lock:
            self._kv.pop(key, None)
            self._lists.pop(key, None)
            self._sets.pop(key, None)

    def lpush(self, key: str, value: str) -> None:
        with self._lock:
            self._lists.setdefault(key, []).insert(0, value)

    def ltrim(self, key: str, start: int, end: int) -> None:
        with self._lock:
            arr = self._lists.get(key, [])
            self._lists[key] = arr[start : end + 1]

    def lrange(self, key: str, start: int, end: int) -> list[str]:
        with self._lock:
            arr = self._lists.get(key, [])
            return arr[start : (None if end == -1 else end + 1)]

    def sadd(self, key: str, value: str) -> None:
        with self._lock:
            self._sets.setdefault(key, set()).add(value)

    def smembers(self, key: str) -> set[str]:
        with self._lock:
            return set(self._sets.get(key, set()))

    def expire(self, key: str, ttl: int) -> None:
        # No-op for lists/sets in fallback memory store
        return None


def compute_device_fingerprint(user_agent: str) -> str:
    normalized = (user_agent or "unknown").strip().lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


class LoginAnomalyDetector:
    """Evaluates login events and records suspicious activity alerts."""

    def __init__(
        self,
        redis_client: Any = None,
        config: Optional[AnomalyConfig] = None,
        alert_callback: Optional[Callable[[SecurityAlert], None]] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._store = redis_client if redis_client is not None else _MemoryStore()
        self.config = config or AnomalyConfig()
        self._alert_callback = alert_callback
        self._clock = clock

    # ---- Key helpers ----
    def _k_fails(self, subject: str) -> str:
        return f"finmind:sec:fails:{subject}"

    def _k_ips(self, user_id: str) -> str:
        return f"finmind:sec:known_ips:{user_id}"

    def _k_devices(self, user_id: str) -> str:
        return f"finmind:sec:known_devices:{user_id}"

    def _k_last_login(self, user_id: str) -> str:
        return f"finmind:sec:last_login:{user_id}"

    def _k_alerts(self, user_id: str) -> str:
        return f"finmind:sec:alerts:{user_id}"

    def _decode(self, val: Any) -> str:
        if isinstance(val, bytes):
            return val.decode("utf-8", errors="replace")
        return str(val)

    def _emit_alert(self, alert: SecurityAlert) -> SecurityAlert:
        key = self._k_alerts(alert.user_id)
        payload = json.dumps(alert.to_dict(), ensure_ascii=False)
        self._store.lpush(key, payload)
        self._store.ltrim(key, 0, self.config.alert_limit - 1)
        self._store.expire(key, self.config.ttl_sec)
        logger.warning(
            "Security alert [%s/%s] user=%s ip=%s msg=%s",
            alert.severity,
            alert.alert_type,
            alert.user_id,
            alert.ip_address,
            alert.message,
        )
        if self._alert_callback:
            try:
                self._alert_callback(alert)
            except Exception as exc:
                logger.error("Alert callback failed: %s", exc)
        return alert

    def record_failed_login(
        self,
        email: str,
        ip_address: str,
        user_agent: str = "",
        user_id: Optional[str] = None,
    ) -> list[SecurityAlert]:
        """Record a failed login attempt and alert if brute-force threshold is reached."""
        now = self._clock()
        subject = (user_id or email or ip_address or "unknown").strip().lower()
        key = self._k_fails(subject)
        raw = self._store.get(key)
        timestamps: list[float] = []
        if raw:
            try:
                timestamps = [
                    float(ts)
                    for ts in json.loads(self._decode(raw))
                    if now - float(ts) <= self.config.failed_window_sec
                ]
            except Exception:
                timestamps = []
        timestamps.append(now)
        self._store.set(key, json.dumps(timestamps), ex=self.config.failed_window_sec)

        alerts: list[SecurityAlert] = []
        if len(timestamps) >= self.config.failed_threshold:
            alert = SecurityAlert(
                id=f"alrt_{uuid.uuid4().hex[:12]}",
                user_id=str(user_id or subject),
                alert_type="BRUTE_FORCE_ATTEMPT",
                severity="high" if len(timestamps) < self.config.failed_threshold * 2 else "critical",
                message=(
                    f"Detected {len(timestamps)} failed login attempts within "
                    f"{self.config.failed_window_sec // 60} minutes from IP {ip_address}."
                ),
                ip_address=ip_address,
                user_agent=user_agent,
                created_at=now,
                metadata={"failed_count": len(timestamps), "email": email},
            )
            alerts.append(self._emit_alert(alert))
        return alerts

    def evaluate_successful_login(
        self,
        user_id: str,
        ip_address: str,
        user_agent: str = "",
    ) -> list[SecurityAlert]:
        """Inspect a successful login for anomalous IP, device, or rapid IP switching."""
        uid = str(user_id)
        now = self._clock()
        ip = (ip_address or "unknown").strip()
        ua = (user_agent or "unknown").strip()
        fp = compute_device_fingerprint(ua)

        # Clear failed-attempt counter on legitimate login
        self._store.delete(self._k_fails(uid))

        known_ips = {self._decode(x) for x in self._store.smembers(self._k_ips(uid))}
        known_devices = {self._decode(x) for x in self._store.smembers(self._k_devices(uid))}
        raw_last = self._store.get(self._k_last_login(uid))
        last_login: Optional[dict[str, Any]] = None
        if raw_last:
            try:
                last_login = json.loads(self._decode(raw_last))
            except Exception:
                last_login = None

        alerts: list[SecurityAlert] = []

        # Only trigger "new IP / new device" once user has established baseline history
        if known_ips and ip not in known_ips:
            alerts.append(
                self._emit_alert(
                    SecurityAlert(
                        id=f"alrt_{uuid.uuid4().hex[:12]}",
                        user_id=uid,
                        alert_type="NEW_IP_LOGIN",
                        severity="medium",
                        message=f"Login from unrecognized IP address: {ip}.",
                        ip_address=ip,
                        user_agent=ua,
                        created_at=now,
                        metadata={"known_ip_count": len(known_ips)},
                    )
                )
            )

        if known_devices and fp not in known_devices:
            alerts.append(
                self._emit_alert(
                    SecurityAlert(
                        id=f"alrt_{uuid.uuid4().hex[:12]}",
                        user_id=uid,
                        alert_type="NEW_DEVICE_LOGIN",
                        severity="medium",
                        message=f"Login from unrecognized device ({ua[:80]}).",
                        ip_address=ip,
                        user_agent=ua,
                        created_at=now,
                        metadata={"device_fingerprint": fp},
                    )
                )
            )

        if last_login:
            prev_ip = last_login.get("ip_address")
            prev_ts = float(last_login.get("timestamp", 0))
            delta = now - prev_ts
            if prev_ip and prev_ip != ip and 0 <= delta <= self.config.rapid_ip_switch_sec:
                alerts.append(
                    self._emit_alert(
                        SecurityAlert(
                            id=f"alrt_{uuid.uuid4().hex[:12]}",
                            user_id=uid,
                            alert_type="RAPID_IP_SWITCH",
                            severity="high",
                            message=(
                                f"Suspicious rapid IP switch from {prev_ip} to {ip} "
                                f"within {int(delta)} seconds."
                            ),
                            ip_address=ip,
                            user_agent=ua,
                            created_at=now,
                            metadata={"previous_ip": prev_ip, "delta_seconds": int(delta)},
                        )
                    )
                )

        # Update baseline state
        self._store.sadd(self._k_ips(uid), ip)
        self._store.expire(self._k_ips(uid), self.config.ttl_sec)
        self._store.sadd(self._k_devices(uid), fp)
        self._store.expire(self._k_devices(uid), self.config.ttl_sec)
        self._store.set(
            self._k_last_login(uid),
            json.dumps({"ip_address": ip, "device_fingerprint": fp, "timestamp": now}),
            ex=self.config.ttl_sec,
        )

        return alerts

    def get_alerts(self, user_id: str, limit: int = 20) -> list[dict[str, Any]]:
        raw_items = self._store.lrange(self._k_alerts(str(user_id)), 0, max(0, limit - 1))
        out = []
        for raw in raw_items:
            try:
                out.append(json.loads(self._decode(raw)))
            except Exception:
                continue
        return out

    def acknowledge_alert(self, user_id: str, alert_id: str) -> bool:
        key = self._k_alerts(str(user_id))
        items = self.get_alerts(user_id, limit=self.config.alert_limit)
        updated = False
        for it in items:
            if it.get("id") == alert_id:
                it["acknowledged"] = True
                updated = True
        if not updated:
            return False
        self._store.delete(key)
        for it in reversed(items):
            self._store.lpush(key, json.dumps(it, ensure_ascii=False))
        self._store.expire(key, self.config.ttl_sec)
        return True
