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

    async def set_lightbar(
        self,
        value: str,
        transition: BR.LightbarTransition = "SMOOTH",
        repeat: bool = False,
    ) -> BR.LightbarAnimation:
        """Play a light bar animation (one of Lightbar.properties.supportedValues).

        With repeat=True the animation loops until another one is played or
        stop_lightbar() is called.
        """
        animation: BR.LightbarValue = {
            "value": value,
            "transition": transition,
            "repeat": repeat,
        }
        return cast(
            BR.LightbarAnimation,
            await self._request("/ui/lightbar", "PUT", {"nextValue": animation}),
        )

    async def stop_lightbar(self) -> BR.LightbarAnimation:
        """Stop the light bar animation that is playing."""
        return cast(
            BR.LightbarAnimation, await self._request("/ui/lightbar", "DELETE")
        )
