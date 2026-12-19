"""Volume and sound settings."""

from __future__ import annotations

from typing import Any, Dict, Optional, Union, cast

from .. import BoseResponse as BR
from .base import SpeakerBase
from .constants import AUDIO_SETTINGS
from .exceptions import BoseInvalidAudioSettingException


class AudioMixin(SpeakerBase):
    """Volume and sound settings."""

    async def get_audio_volume(self) -> BR.AudioVolume:
        """Retrieve the current audio volume."""
        return cast(BR.AudioVolume, await self._request("/audio/volume", "GET"))

    async def set_audio_volume(self, volume: int) -> BR.AudioVolume:
        """Set the audio volume to the specified value."""
        body = {"value": volume}
        return cast(BR.AudioVolume, await self._request("/audio/volume", "PUT", body))

    async def set_audio_volume_muted(self, muted: bool) -> BR.AudioVolume:
        """Set the audio volume muted state."""
        body = {"muted": muted}
        return cast(BR.AudioVolume, await self._request("/audio/volume", "PUT", body))

    async def get_audio_setting(self, option: str) -> BR.Audio:
        """Retrieve an audio setting value (one of AUDIO_SETTINGS)."""
        if option not in AUDIO_SETTINGS:
            ex = BoseInvalidAudioSettingException(option)
            if self._on_exception:
                self._on_exception(ex)
            raise ex
        return cast(BR.Audio, await self._request("/audio/" + option, "GET"))

    async def set_audio_setting(self, option: str, value: int) -> BR.Audio:
        """Set an audio setting value (one of AUDIO_SETTINGS)."""
        if option not in AUDIO_SETTINGS:
            ex = BoseInvalidAudioSettingException(option)
            if self._on_exception:
                self._on_exception(ex)
            raise ex
        return cast(
            BR.Audio, await self._request("/audio/" + option, "POST", {"value": value})
        )

    async def get_audio_mode(self) -> BR.AudioMode:
        """Retrieve the audio mode."""
        return cast(BR.AudioMode, await self._request("/audio/mode", "GET"))

    async def set_audio_mode(self, mode: str) -> bool:
        """Set the audio mode."""
        result = await self._request("/audio/mode", "POST", {"value": mode})
        return result.get("value") == mode

    async def get_dual_mono_setting(self) -> BR.DualMonoSettings:
        """Retrieve the dual mono setting."""
        return cast(
            BR.DualMonoSettings, await self._request("/audio/dualMonoSelect", "GET")
        )

    async def set_dual_mono_setting(self, value: Union[int, str]) -> bool:
        """Set the dual mono setting."""
        result = await self._request("/audio/dualMonoSelect", "POST", {"value": value})
        return result.get("value") == value

    async def get_rebroadcast_latency_mode(self) -> BR.RebroadcastLatencyMode:
        """Retrieve the rebroadcast latency mode."""
        return cast(
            BR.RebroadcastLatencyMode,
            await self._request("/audio/rebroadcastLatency/mode", "GET"),
        )

    async def set_rebroadcast_latency_mode(self, mode: str) -> bool:
        """Set the rebroadcast latency mode."""
        result = await self._request(
            "/audio/rebroadcastLatency/mode", "PUT", {"mode": mode}
        )
        return result.get("mode") == mode

    async def get_cec_settings(self) -> BR.CecSettings:
        """Retrieve the CEC settings."""
        return cast(BR.CecSettings, await self._request("/cec", "GET"))

    async def set_cec_settings(
        self, mode: Union[BR.CecMode, BR.CecSettingsSupportedValuesEnum]
    ) -> BR.CecSettings:
        """Set the CEC settings."""
        return cast(BR.CecSettings, await self._request("/cec", "PUT", {"mode": mode}))

    async def get_subwoofer_polarity(self) -> BR.SubwooferPolarity:
        """Retrieve the subwoofer polarity"""
        return cast(
            BR.SubwooferPolarity, await self._request("/audio/subwooferPolarity", "GET")
        )

    async def set_subwoofer_polarity(
        self, value: BR.SubwooferPolarityValue
    ) -> BR.SubwooferPolarity:
        """Set the subwoofer polarity (POLARITY_IN_PHASE or POLARITY_OUT_OF_PHASE)."""
        return cast(
            BR.SubwooferPolarity,
            await self._request("/audio/subwooferPolarity", "PUT", {"value": value}),
        )

    async def get_auto_volume(self) -> BR.AudioChoice:
        """Retrieve the auto volume setting."""
        return cast(BR.AudioChoice, await self._request("/audio/autoVolume", "GET"))

    async def set_auto_volume(self, value: str) -> BR.AudioChoice:
        """Set the auto volume setting (see properties.supportedValues)."""
        return cast(
            BR.AudioChoice,
            await self._request("/audio/autoVolume", "PUT", {"value": value}),
        )

    async def get_audio_content_type(self) -> BR.AudioChoice:
        """Retrieve the audio content type."""
        return cast(BR.AudioChoice, await self._request("/audio/contentType", "GET"))

    async def set_audio_content_type(self, value: str) -> BR.AudioChoice:
        """Set the audio content type."""
        return cast(
            BR.AudioChoice,
            await self._request("/audio/contentType", "PUT", {"value": value}),
        )

    async def get_eq_select(self) -> BR.EqSelect:
        """Retrieve the selected EQ."""
        return cast(BR.EqSelect, await self._request("/audio/eqSelect", "GET"))

    async def set_eq_select(self, mode: str) -> BR.EqSelect:
        """Select an EQ (see properties.supportedModes)."""
        return cast(
            BR.EqSelect, await self._request("/audio/eqSelect", "PUT", {"mode": mode})
        )

    async def get_audio_format(self) -> BR.AudioFormat:
        """Retrieve the format of the current input signal."""
        return cast(BR.AudioFormat, await self._request("/audio/format", "GET"))

    async def get_mount_orientation(self) -> BR.MountOrientation:
        """Retrieve whether the soundbar is set up on a table or the wall."""
        return cast(
            BR.MountOrientation, await self._request("/audio/mountOrientation", "GET")
        )

    async def set_mount_orientation(self, orientation: str) -> BR.MountOrientation:
        """Set the mount orientation (see properties.supportedOrientations)."""
        return cast(
            BR.MountOrientation,
            await self._request(
                "/audio/mountOrientation", "PUT", {"orientation": orientation}
            ),
        )

    async def get_upmixer(self) -> BR.UpmixerSelect:
        """Retrieve the selected upmixer (Bose or Dolby)."""
        return cast(
            BR.UpmixerSelect, await self._request("/audio/upmixerSelect", "GET")
        )

    async def set_upmixer(self, value: str) -> BR.UpmixerSelect:
        """Select the upmixer (see properties.supportedValues)."""
        return cast(
            BR.UpmixerSelect,
            await self._request("/audio/upmixerSelect", "PUT", {"value": value}),
        )

    async def volume_up(self, delta: Optional[int] = None) -> BR.AudioVolume:
        """Raise the volume by one step, or by delta."""
        body: Dict[str, Any] = {} if delta is None else {"delta": delta}
        return cast(
            BR.AudioVolume,
            await self._request("/audio/volume/increment", "PUT", body),
        )

    async def volume_down(self, delta: Optional[int] = None) -> BR.AudioVolume:
        """Lower the volume by one step, or by delta."""
        body: Dict[str, Any] = {} if delta is None else {"delta": delta}
        return cast(
            BR.AudioVolume,
            await self._request("/audio/volume/decrement", "PUT", body),
        )
