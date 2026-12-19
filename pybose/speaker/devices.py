"""Connected devices (TV, set-top boxes)."""

from __future__ import annotations

from typing import Any, Dict, Optional, cast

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

    async def get_remote_integration(self) -> BR.RemoteIntegration:
        """Retrieve the state of the remote setup session."""
        return cast(
            BR.RemoteIntegration, await self._request("/remote/integration", "GET")
        )

    async def set_remote_integration(
        self,
        action: BR.RemoteIntegrationAction,
        device_type: Optional[str] = None,
        device_brand: Optional[str] = None,
        input_route: Optional[str] = None,
        response: Optional[str] = None,
    ) -> BR.RemoteIntegration:
        """Drive the remote setup session (start, answer a key test, complete, cancel)."""
        body: Dict[str, Any] = {"action": action}
        if device_type is not None:
            body["deviceType"] = device_type
        if device_brand is not None:
            body["deviceBrand"] = device_brand
        if input_route is not None:
            body["inputRoute"] = input_route
        if response is not None:
            body["response"] = response
        return cast(
            BR.RemoteIntegration,
            await self._request("/remote/integration", "PUT", body),
        )

    async def get_remote_brand_list(
        self, device_type: str, filter: Optional[str] = None
    ) -> BR.RemoteBrandList:
        """List the brands the remote can learn for a device type (e.g. DEVICE_TYPE_TV)."""
        body: Dict[str, Any] = {"deviceType": device_type}
        if filter is not None:
            body["filter"] = filter
        return cast(
            BR.RemoteBrandList,
            await self._request("/remote/integration/brandList", "POST", body),
        )

    async def set_remote_direct_entry(
        self, device_type: str, brand: str, model: str
    ) -> BR.RemoteDirectEntry:
        """Set up the remote for a device by brand and model, without a key test."""
        body = {"deviceType": device_type, "brand": brand, "model": model}
        return cast(
            BR.RemoteDirectEntry,
            await self._request("/remote/integration/directEntry", "PUT", body),
        )

    async def get_video_format(self) -> BR.VideoFormat:
        """Retrieve the video format of the HDMI output."""
        return cast(BR.VideoFormat, await self._request("/video/format", "GET"))

    async def get_hpd_delay(self) -> BR.HpdDelay:
        """Retrieve the HDMI hot plug detect delay and its range."""
        return cast(BR.HpdDelay, await self._request("/video/source/hpdDelay", "GET"))

    async def set_hpd_delay(self, value: int) -> BR.HpdDelay:
        """Set the HDMI hot plug detect delay (see get_hpd_delay for the range)."""
        return cast(
            BR.HpdDelay,
            await self._request("/video/source/hpdDelay", "PUT", {"value": value}),
        )

    async def get_physical_address_mode(self) -> BR.PhysicalAddressMode:
        """Retrieve whether the HDMI-CEC physical address is kept."""
        return cast(
            BR.PhysicalAddressMode,
            await self._request("/video/source/physicalAddressMode", "GET"),
        )

    async def set_physical_address_mode(
        self, save_address: bool
    ) -> BR.PhysicalAddressMode:
        """Keep (True) or renegotiate (False) the HDMI-CEC physical address."""
        return cast(
            BR.PhysicalAddressMode,
            await self._request(
                "/video/source/physicalAddressMode",
                "PUT",
                {"saveAddress": save_address},
            ),
        )
