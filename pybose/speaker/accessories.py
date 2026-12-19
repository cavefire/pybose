"""Rear speakers and bass modules."""

from __future__ import annotations

from typing import Any, Dict, Optional, cast

from .. import BoseResponse as BR
from .base import SpeakerBase


class AccessoriesMixin(SpeakerBase):
    """Rear speakers and bass modules."""

    async def get_accessories(self) -> BR.Accessories:
        """Retrieve accessories information."""
        return cast(BR.Accessories, await self._request("/accessories", "GET"))

    async def put_accessories(
        self, subs_enabled: Optional[bool] = None, rears_enabled: Optional[bool] = None
    ) -> BR.Accessories:
        """Enable or disable the sub and rear accessories.

        A value left as None keeps the device's current setting.
        """
        if subs_enabled is None or rears_enabled is None:
            enabled = (await self.get_accessories()).get("enabled", {})
            if subs_enabled is None:
                subs_enabled = enabled.get("subs")
            if rears_enabled is None:
                rears_enabled = enabled.get("rears")
        body = {"enabled": {"rears": rears_enabled, "subs": subs_enabled}}
        return cast(BR.Accessories, await self._request("/accessories", "PUT", body))

    async def get_adaptiq(self) -> BR.AdaptIQStatus:
        """Retrieve the ADAPTiQ room calibration state."""
        return cast(BR.AdaptIQStatus, await self._request("/adaptiq", "GET"))

    async def set_adaptiq(
        self, action: BR.AdaptIQAction, mode: Optional[str] = None
    ) -> BR.AdaptIQStatus:
        """Start (ACTION_ENTER), step through or cancel ADAPTiQ calibration.

        Calibration needs the ADAPTiQ headset connected to the device.
        """
        body: Dict[str, Any] = {"action": action}
        if mode is not None:
            body["mode"] = mode
        return cast(BR.AdaptIQStatus, await self._request("/adaptiq", "PUT", body))

    async def play_accessory_tones(
        self, rears: bool = False, subs: bool = False
    ) -> Dict[str, Any]:
        """Play test tones on the rear speakers and/or the bass module."""
        return await self._request(
            "/accessories/playTones", "PUT", {"rears": rears, "subs": subs}
        )
