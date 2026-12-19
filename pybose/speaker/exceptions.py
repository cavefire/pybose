"""Exceptions raised by BoseSpeaker."""

import json
import logging
from typing import Any, Dict

# Logged under the name it always had, so existing log filters keep working.
_LOGGER = logging.getLogger("pybose.BoseSpeaker")


class BoseFunctionNotSupportedException(Exception):
    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(self.message)


class BoseNotConnectedException(Exception):
    def __init__(self) -> None:
        self.message = "Not connected: call connect() first."
        super().__init__(self.message)


class BoseAuthMissingException(Exception):
    def __init__(self) -> None:
        self.message = "No access token available: pass a logged-in BoseAuth."
        super().__init__(self.message)


class BoseCapabilitiesNotLoadedException(Exception):
    def __init__(self) -> None:
        self.message = "Capabilities not loaded yet."
        super().__init__(self.message)


class BoseInvalidAudioSettingException(Exception):
    def __init__(self, setting: str) -> None:
        self.setting = setting
        self.message = f"Invalid audio setting: {setting}"
        super().__init__(self.message)


class BoseRequestException(Exception):
    def __init__(
        self,
        method: str,
        resource: str,
        body: Dict[str, Any],
        http_status: int,
        error_status: int,
        message: str,
    ) -> None:
        self.method = method
        self.resource = resource
        self.body = body
        self.http_status = http_status
        self.error_status = error_status
        self.message = message

        super().__init__(
            f"'{method} {resource}' returned {http_status}: Bose Error #{error_status} - {self.message}"
        )
        _LOGGER.debug(f"Request body for previous error: {json.dumps(body, indent=4)}")
