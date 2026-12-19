"""Connected devices (TV, set-top boxes)."""

from __future__ import annotations

from typing import cast

from .. import BoseResponse as BR
from .base import SpeakerBase


class DevicesMixin(SpeakerBase):
    """Connected devices (TV, set-top boxes)."""

    async def get_configured_devices(self) -> BR.ConfiguredDevices:
        """Retrieve the configured external devices (e.g. the TV on HDMI)."""
        return cast(
            BR.ConfiguredDevices,
            await self._request("/device/configuredDevices", "GET"),
        )
