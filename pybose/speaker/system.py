"""System information, power, timeouts, update and locale."""

from __future__ import annotations

from typing import Any, Dict, cast

from .. import BoseResponse as BR
from .base import SpeakerBase


class SystemMixin(SpeakerBase):
    """System information, power, timeouts, update and locale."""

    async def get_system_info(self) -> BR.SystemInfo:
        """Retrieve system information."""
        return cast(BR.SystemInfo, await self._request("/system/info", "GET"))

    async def get_power_state(self) -> BR.SystemPowerControl:
        """Retrieve the power state of the device."""
        return cast(
            BR.SystemPowerControl, await self._request("/system/power/control", "GET")
        )

    async def set_power_state(self, state: bool) -> None:
        """Set the device power state."""
        body = {"power": "ON" if state else "OFF"}
        await self._request("/system/power/control", "POST", body)

    async def get_battery_status(self) -> BR.Battery:
        """Retrieve battery status."""
        return cast(BR.Battery, await self._request("/system/battery", "GET"))

    async def get_system_timeout(self) -> BR.SystemTimeout:
        """Retrieve the system timeout settings."""
        return cast(
            BR.SystemTimeout, await self._request("/system/power/timeouts", "GET")
        )

    async def set_system_timeout(
        self, no_audio: bool, no_video: bool
    ) -> BR.SystemTimeout:
        """Set system timeout settings."""
        body = {"noAudio": no_audio, "noVideo": no_video}
        return cast(
            BR.SystemTimeout, await self._request("/system/power/timeouts", "PUT", body)
        )

    async def get_product_settings(self) -> BR.ProductSettings:
        """Retrieve the product settings."""
        return cast(
            BR.ProductSettings, await self._request("/system/productSettings", "GET")
        )

    async def get_optical_auto_wake(self) -> BR.EnabledSetting:
        """Retrieve whether the device wakes up on an optical input signal."""
        return cast(
            BR.EnabledSetting,
            await self._request("/system/power/mode/opticalAutoWake", "GET"),
        )

    async def set_optical_auto_wake(self, enabled: bool) -> BR.EnabledSetting:
        """Enable or disable waking up on an optical input signal."""
        return cast(
            BR.EnabledSetting,
            await self._request(
                "/system/power/mode/opticalAutoWake", "PUT", {"enabled": enabled}
            ),
        )

    async def get_tv_audio_priority(self) -> BR.EnabledSetting:
        """Retrieve the TV audio priority setting."""
        return cast(
            BR.EnabledSetting,
            await self._request("/system/power/mode/tvAudioPriority", "GET"),
        )

    async def set_tv_audio_priority(self, enabled: bool) -> BR.EnabledSetting:
        """Enable or disable TV audio priority."""
        return cast(
            BR.EnabledSetting,
            await self._request(
                "/system/power/mode/tvAudioPriority", "PUT", {"enabled": enabled}
            ),
        )

    async def get_power_macro(self) -> BR.PowerMacro:
        """Retrieve the power macro (switch the TV on together with the device)."""
        return cast(BR.PowerMacro, await self._request("/system/power/macro", "GET"))

    async def set_power_macro(self, enabled: bool, power_on_tv: bool) -> BR.PowerMacro:
        """Configure the power macro."""
        body = {"enabled": enabled, "powerOnTv": power_on_tv}
        return cast(
            BR.PowerMacro, await self._request("/system/power/macro", "PUT", body)
        )

    async def get_product_name(self) -> BR.ProductName:
        """Retrieve the user-visible device name."""
        return cast(BR.ProductName, await self._request("/system/productName", "GET"))

    async def set_product_name(self, name: str) -> BR.ProductName:
        """Rename the device."""
        return cast(
            BR.ProductName,
            await self._request("/system/productName", "PUT", {"name": name}),
        )

    async def get_system_state(self) -> BR.SystemState:
        """Retrieve the system state (e.g. IDLE, NETWORK_STANDBY)."""
        return cast(BR.SystemState, await self._request("/system/state", "GET"))

    async def get_operational_mode_state(self) -> BR.SystemState:
        """Retrieve the operational mode (e.g. ON_MAIN)."""
        return cast(BR.SystemState, await self._request("/operationalModeState", "GET"))

    async def get_update_status(self) -> BR.SystemUpdateStatus:
        """Retrieve the software update status."""
        return cast(
            BR.SystemUpdateStatus, await self._request("/system/update/status", "GET")
        )

    async def get_time_zone(self) -> BR.TimeZone:
        """Retrieve the configured time zone."""
        return cast(BR.TimeZone, await self._request("/system/timeZone", "GET"))

    async def get_language(self) -> BR.Language:
        """Retrieve the configured language."""
        return cast(BR.Language, await self._request("/system/language", "GET"))

    async def get_voice_settings(self) -> BR.VoiceSettings:
        """Retrieve the voice assistant settings."""
        return cast(BR.VoiceSettings, await self._request("/voice/settings", "GET"))

    async def start_update(self, delay: int = 0) -> Dict[str, Any]:
        """Install an available software update (see get_update_status), after delay seconds."""
        return await self._request("/system/update/start", "PUT", {"delay": delay})
