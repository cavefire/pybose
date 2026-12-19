"""Light bar."""

from __future__ import annotations

from typing import cast

from .. import BoseResponse as BR
from .base import SpeakerBase


class UiMixin(SpeakerBase):
    """Light bar."""

    async def get_lightbar(self) -> BR.Lightbar:
        """Retrieve the light bar animation state."""
        return cast(BR.Lightbar, await self._request("/ui/lightbar", "GET"))
