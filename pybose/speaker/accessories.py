"""Rear speakers and bass modules."""

from __future__ import annotations

from typing import Optional, cast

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
