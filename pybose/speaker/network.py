"""Network status."""

from __future__ import annotations

from typing import cast

from .. import BoseResponse as BR
from .base import SpeakerBase


class NetworkMixin(SpeakerBase):
    """Network status."""

    async def get_network_status(self) -> BR.NetworkStatus:
        """Retrieve the network status."""
        return cast(BR.NetworkStatus, await self._request("/network/status", "GET"))

    async def get_wifi_status(self) -> BR.WifiStatus:
        """Retrieve the WiFi status."""
        return cast(BR.WifiStatus, await self._request("/network/wifi/status", "GET"))

    async def get_wan_status(self) -> BR.WanStatus:
        """Retrieve whether the device reaches the internet."""
        return cast(BR.WanStatus, await self._request("/network/wanStatus", "GET"))

    async def get_wifi_profiles(self) -> BR.WifiProfiles:
        """Retrieve the saved WiFi networks."""
        return cast(
            BR.WifiProfiles, await self._request("/network/wifi/profile", "GET")
        )
