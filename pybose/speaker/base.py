"""Base class of the speaker mixins."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from pybose.BoseAuth import BoseAuth

from .. import BoseResponse as BR


class SpeakerBase:
    """What the mixins rely on. BoseSpeaker provides the implementation."""

    _device_id: Optional[str]
    _bose_auth: Optional[BoseAuth]
    _on_exception: Optional[Callable[[Exception], None]]
    _capabilities: Optional[BR.Capabilities]
    _subscribed_resources: List[str]

    async def _request(
        self,
        resource: str,
        method: str,
        body: Optional[Dict[str, Any]] = None,
        withHeaders: bool = False,
        waitForResponse: bool = True,
        version: Optional[int] = None,
        checkCapabilities: bool = True,
        timeout: Optional[float] = None,
        _attempt: int = 0,
    ) -> Dict[str, Any]:
        """Send a request to the speaker (implemented by BoseSpeaker)."""
        raise NotImplementedError
