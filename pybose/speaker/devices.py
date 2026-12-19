"""Connected devices (TV, set-top boxes)."""

from __future__ import annotations

from typing import Any, Dict, cast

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

    async def get_assumed_tvs(self) -> BR.AssumedDevices:
        """Retrieve the TVs the device found but that are not set up yet."""
        return cast(
            BR.AssumedDevices, await self._request("/device/assumed/TVs", "GET")
        )

    async def get_assumed_sources(self) -> BR.AssumedDevices:
        """Retrieve the source devices (e.g. Apple TV) the device found via HDMI-CEC."""
        return cast(
            BR.AssumedDevices, await self._request("/device/assumed/sources", "GET")
        )

    async def set_device_input(self, input: BR.DeviceInputName) -> Dict[str, Any]:
        """Switch the TV to an HDMI input (HDMI1 to HDMI6)."""
        return await self._request("/device/input/select", "PUT", {"input": input})

    async def set_peripheral_power(
        self, peripheral: str, power: BR.PeripheralPowerState
    ) -> Dict[str, Any]:
        """Switch a connected device (e.g. "TV", see get_configured_devices) on or off."""
        body = {"peripheral": peripheral, "power": power}
        return await self._request("/device/peripheral/power", "PUT", body)

    async def set_peripheral_channel(self, channel: str) -> Dict[str, Any]:
        """Tune the connected TV or set-top box to a channel."""
        return await self._request(
            "/device/peripheral/channel", "PUT", {"channel": channel}
        )

    async def change_peripheral_channel(self, delta: int) -> Dict[str, Any]:
        """Change the channel of the connected TV or set-top box by delta (e.g. 1 or -1)."""
        return await self._request(
            "/device/peripheral/channel/delta", "PUT", {"delta": delta}
        )

    async def launch_peripheral_app(self, source: str) -> Dict[str, Any]:
        """Launch an app on the connected device (a DEVICE_APP_* name, e.g. DEVICE_APP_NETFLIX)."""
        return await self._request(
            "/device/peripheral/launch", "PUT", {"source": source}
        )

    async def setup_device(self, device: BR.ControllableDevice) -> Dict[str, Any]:
        """Add a device to control (e.g. one from get_assumed_tvs())."""
        return await self._request("/device/setup", "POST", dict(device))

    async def configure_device(
        self, configuration: BR.DeviceConfiguration
    ) -> Dict[str, Any]:
        """Change the configuration of a set-up device (see get_configured_devices)."""
        return await self._request("/device/configure", "PUT", dict(configuration))

    async def set_device_cable_info(self, value: BR.DeviceConfigValue) -> Dict[str, Any]:
        """Set the cable or satellite provider details (cableProvider, zipcode, pin)."""
        return await self._request("/device/configure/cableInfo", "PUT", dict(value))

    async def remove_device(self, device_id: BR.DeviceId) -> Dict[str, Any]:
        """Remove a set-up device (e.g. "TV" or "SLOT_0")."""
        return await self._request("/device/remove", "PUT", {"id": device_id})
