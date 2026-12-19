"""Playback, sources and casting."""

from __future__ import annotations

from typing import Any, Dict, Union, cast

from .. import BoseResponse as BR
from .base import SpeakerBase
from .exceptions import BoseAuthMissingException


class ContentMixin(SpeakerBase):
    """Playback, sources and casting."""

    async def get_now_playing(self) -> BR.ContentNowPlaying:
        """Retrieve the currently playing content."""
        return cast(
            BR.ContentNowPlaying, await self._request("/content/nowPlaying", "GET")
        )

    async def _control_transport(self, control: str) -> BR.ContentNowPlaying:
        """Send a transport control command."""
        body = {"state": control}
        return cast(
            BR.ContentNowPlaying,
            await self._request("/content/transportControl", "PUT", body),
        )

    async def pause(self) -> BR.ContentNowPlaying:
        """Pause playback."""
        return await self._control_transport("PAUSE")

    async def play(self) -> BR.ContentNowPlaying:
        """Resume playback."""
        return await self._control_transport("PLAY")

    async def skip_next(self) -> BR.ContentNowPlaying:
        """Skip to the next item."""
        return await self._control_transport("SKIPNEXT")

    async def skip_previous(self) -> BR.ContentNowPlaying:
        """Skip to the previous item."""
        return await self._control_transport("SKIPPREVIOUS")

    async def seek(self, position: Union[float, int]) -> BR.ContentNowPlaying:
        """Seek to a specified position (in seconds)."""
        body = {"position": position, "state": "SEEK"}
        return cast(
            BR.ContentNowPlaying,
            await self._request("/content/transportControl", "PUT", body),
        )

    async def request_playback_preset(
        self, preset: BR.Preset, initiator_id: str
    ) -> Dict[str, Any]:
        """Request a playback preset."""
        content_item = preset["actions"][0]["payload"]["contentItem"]
        body = {
            "source": content_item.get("source"),
            "initiatorID": initiator_id,
            "sourceAccount": content_item.get("sourceAccount"),
            "preset": {
                "location": content_item.get("location"),
                "name": content_item.get("name"),
                "containerArt": content_item.get("containerArt"),
                "presetable": content_item.get("presetable"),
                "type": content_item.get("type"),
            },
        }
        return await self._request("/content/playbackRequest", "POST", body)

    async def switch_tv_source(self) -> BR.ContentNowPlaying:
        """Switch the speaker’s source to TV."""
        return await self.set_source("PRODUCT", "TV")

    async def set_source(self, source: str, sourceAccount: str) -> BR.ContentNowPlaying:
        """Set the playback source."""
        body = {"source": source, "sourceAccount": sourceAccount}
        return cast(
            BR.ContentNowPlaying,
            await self._request("/content/playbackRequest", "POST", body),
        )

    async def get_sources(self) -> BR.Sources:
        """Retrieve available sources."""
        return cast(BR.Sources, await self._request("/system/sources", "GET"))

    async def set_shuffle(self, shuffle: bool) -> Dict[str, Any]:
        """Turn shuffle on or off for the current content."""
        value: BR.ShuffleValue = "ON" if shuffle else "OFF"
        return await self._request(
            "/content/nowPlaying/shuffle", "POST", {"shuffle": value}
        )

    async def set_repeat(self, repeat: BR.RepeatValue) -> Dict[str, Any]:
        """Set the repeat mode for the current content."""
        return await self._request(
            "/content/nowPlaying/repeat", "POST", {"repeat": repeat}
        )

    async def get_cast_settings(self) -> BR.CastSettings:
        """Retrieve the Chromecast settings (isEnable tells whether casting is set up)."""
        return cast(BR.CastSettings, await self._request("/cast/settings", "GET"))

    async def set_chromecast(self, enable: bool = True) -> Dict[str, Any]:
        """Enable Chromecast on the device (PUT /cast/setup)."""
        cached = self._bose_auth.getCachedToken() if self._bose_auth else None
        if cached is None:
            raise BoseAuthMissingException()
        body: Dict[str, Any] = {"bosePersonID": cached.get("bose_person_id")}
        return await self._request(
            "/cast/setup" if enable else "/cast/teardown", "PUT", body
        )

    async def set_favorite(self, favorite: bool) -> BR.ContentNowPlaying:
        """Mark the current track as a favorite, or remove the mark."""
        value: BR.FavoriteValue = "YES" if favorite else "NO"
        return cast(
            BR.ContentNowPlaying,
            await self._request(
                "/content/nowPlaying/favorite", "POST", {"favorite": value}
            ),
        )

    async def set_rating(self, rating: BR.RatingValue) -> BR.ContentNowPlaying:
        """Rate the current track (UP, DOWN or UNRATED)."""
        return cast(
            BR.ContentNowPlaying,
            await self._request("/content/nowPlaying/rating", "POST", {"rating": rating}),
        )

    async def select_last_source(self) -> BR.TextResponse:
        """Switch back to the last source (this is a GET, but it changes the source)."""
        return cast(
            BR.TextResponse, await self._request("/content/selectLastSource", "GET")
        )

    async def select_last_streaming_source(self) -> BR.TextResponse:
        """Switch back to the last streaming source (this is a GET, but it changes the source)."""
        return cast(
            BR.TextResponse,
            await self._request("/content/selectLastStreamingSource", "GET"),
        )
