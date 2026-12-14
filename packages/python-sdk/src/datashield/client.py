"""Synchronous HTTP client for the DataShield REST API."""
from __future__ import annotations

from typing import Iterable

import httpx

from .exceptions import DataShieldAPIError, DataShieldProtocolError
from .models import AnonymizationResult, InspectionResult


class DataShield:
    """Small, explicit client for a DataShield API instance.

    The client never logs request bodies. Pass an existing httpx.Client when
    you need custom transport, proxies, or test configuration.
    """

    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        *,
        timeout: float = 10.0,
        api_key: str | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._owns_client = http_client is None
        self._http = http_client or httpx.Client(timeout=timeout)

    def inspect(
        self,
        text: str,
        *,
        min_confidence: float = 0.4,
        entity_allowlist: Iterable[str] | None = None,
    ) -> InspectionResult:
        payload = self._payload(text, min_confidence, entity_allowlist)
        data = self._post("/api/v1/inspect", payload)
        try:
            return InspectionResult.from_dict(data)
        except (KeyError, TypeError, ValueError) as exc:
            raise DataShieldProtocolError("Invalid inspect response schema") from exc

    def anonymize(
        self,
        text: str,
        *,
        min_confidence: float = 0.4,
        entity_allowlist: Iterable[str] | None = None,
    ) -> AnonymizationResult:
        payload = self._payload(text, min_confidence, entity_allowlist)
        data = self._post("/api/v1/anonymize", payload)
        try:
            return AnonymizationResult.from_dict(data)
        except (KeyError, TypeError, ValueError) as exc:
            raise DataShieldProtocolError("Invalid anonymize response schema") from exc

    @staticmethod
    def _payload(
        text: str,
        min_confidence: float,
        entity_allowlist: Iterable[str] | None,
    ) -> dict:
        payload = {"text": text, "min_confidence": min_confidence}
        if entity_allowlist is not None:
            payload["entity_allowlist"] = list(entity_allowlist)
        return payload

    def _post(self, path: str, payload: dict) -> dict:
        headers = {"X-API-Key": self._api_key} if self._api_key else None
        try:
            response = self._http.post(
                f"{self.base_url}{path}",
                json=payload,
                headers=headers,
            )
        except httpx.HTTPError:
            # Preserve the transport exception without copying request data.
            raise
        if not response.is_success:
            try:
                detail = response.json()
                message = str(detail.get("detail", detail))
            except (ValueError, AttributeError):
                message = "The server returned an error response"
            raise DataShieldAPIError(response.status_code, message)
        try:
            data = response.json()
        except ValueError as exc:
            raise DataShieldProtocolError("API returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise DataShieldProtocolError("API response must be a JSON object")
        return data

    def close(self) -> None:
        if self._owns_client:
            self._http.close()

    def __enter__(self) -> "DataShield":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
