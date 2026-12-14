"""Exceptions raised by the DataShield client."""


class DataShieldError(Exception):
    """Base exception for client and API errors."""


class DataShieldAPIError(DataShieldError):
    """The API returned a non-success HTTP status."""

    def __init__(self, status_code: int, message: str):
        self.status_code = status_code
        self.message = message
        super().__init__(f"DataShield API returned HTTP {status_code}: {message}")


class DataShieldProtocolError(DataShieldError):
    """The API response could not be decoded into the documented schema."""
