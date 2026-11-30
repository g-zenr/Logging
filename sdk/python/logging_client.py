"""Logging platform SDK for Python (FastAPI/any). No credentials embedded."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Optional

import httpx


class LoggingClient:
    def __init__(
        self,
        base_url: str,
        token: Callable[[], str],
        org: str,
        app: str,
        env: str,
        service: str = "",
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.org = org
        self.app = app
        self.env = env
        self.service = service
        self._http = httpx.Client(timeout=timeout)

    def _base(self, event_type: str, message: str = "", severity: str = "INFO",
              attributes: Optional[dict[str, Any]] = None, **kw: Any) -> dict[str, Any]:
        body: dict[str, Any] = {
            "event_id": kw.get("event_id") or str(uuid.uuid4()),
            "occurred_at": datetime.now(timezone.utc).isoformat(),
            "organization_id": self.org,
            "application_id": self.app,
            "environment": self.env,
            "service": self.service,
            "severity": severity,
            "event_type": event_type,
            "message": message,
            "attributes": attributes or {},
        }
        body.update({k: v for k, v in kw.items() if k != "event_id" and v is not None})
        return body

    def _post(self, path: str, body: Any) -> None:
        r = self._http.post(
            self.base_url + path,
            json=body,
            headers={"Authorization": f"Bearer {self.token()}"},
        )
        if r.status_code not in (200, 201, 202, 207):
            raise RuntimeError(f"logging: unexpected status {r.status_code}: {r.text[:200]}")

    def debug(self, msg: str, attributes: Optional[dict[str, Any]] = None) -> None:
        self._post("/v1/logs", self._base("log.message", msg, "DEBUG", attributes))

    def info(self, msg: str, attributes: Optional[dict[str, Any]] = None) -> None:
        self._post("/v1/logs", self._base("log.message", msg, "INFO", attributes))

    def warn(self, msg: str, attributes: Optional[dict[str, Any]] = None) -> None:
        self._post("/v1/logs", self._base("log.message", msg, "WARN", attributes))

    def error(self, msg: str, attributes: Optional[dict[str, Any]] = None) -> None:
        self._post("/v1/logs", self._base("log.message", msg, "ERROR", attributes))

    def audit(self, event_type: str, **kw: Any) -> None:
        self._post("/v1/audit/events", self._base(event_type, **kw))

    def activity(self, event_type: str, **kw: Any) -> None:
        self._post("/v1/activity/events", self._base(event_type, **kw))

    def security(self, event_type: str, **kw: Any) -> None:
        self._post("/v1/security/events", self._base(event_type, **kw))

    def business(self, event_type: str, **kw: Any) -> None:
        self._post("/v1/business/events", self._base(event_type, **kw))

    def flush(self) -> None:
        return None

    def close(self) -> None:
        self._http.close()
