"""Active groups (multi-room)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, cast

from .. import BoseResponse as BR
from .base import SpeakerBase


class GroupingMixin(SpeakerBase):
    """Active groups (multi-room)."""

    async def get_active_groups(self) -> List[BR.ActiveGroup]:
        """Retrieve active groups."""
        groups = await self._request("/grouping/activeGroups", "GET")
        return [cast(BR.ActiveGroup, group) for group in groups.get("activeGroups", [])]

    async def set_active_group(self, other_product_ids: List[str]) -> Dict[str, Any]:
        """Set the active group including this device and other products."""
        body: Dict[str, List[Dict[str, Any]]] = {
            "products": [{"productId": self._device_id, "role": "NORMAL"}]
        }
        for product_id in other_product_ids:
            body["products"].append({"productId": product_id, "role": "NORMAL"})
        return await self._request("/grouping/activeGroups", "POST", body)

    async def add_to_active_group(
        self, active_group_id: str, other_product_ids: List[str]
    ) -> Dict[str, Any]:
        """Add products to the active group."""
        body = {
            "activeGroupId": active_group_id,
            "addProducts": [
                {"productId": pid, "role": "NORMAL"} for pid in other_product_ids
            ],
            "addGroups": [],
            "removeGroups": [],
            "removeProducts": [],
        }
        return await self._request("/grouping/activeGroups", "PUT", body)

    async def remove_from_active_group(
        self, active_group_id: str, other_product_ids: List[str]
    ) -> Dict[str, Any]:
        """Remove products from the active group."""
        body = {
            "name": "",
            "activeGroupId": active_group_id,
            "addProducts": [],
            "addGroups": [],
            "removeGroups": [],
            "removeProducts": [
                {"productId": pid, "role": "NORMAL"} for pid in other_product_ids
            ],
        }
        return await self._request("/grouping/activeGroups", "PUT", body)

    async def stop_active_groups(self) -> Dict[str, Any]:
        """Stop all active groups."""
        return await self._request("/grouping/activeGroups", "DELETE")

    async def get_active_group_status(
        self, active_group_id: str, group_type: Optional[BR.GroupType] = None
    ) -> BR.ActiveGroupStatus:
        """Retrieve the status of an active group (see get_active_groups)."""
        body: Dict[str, Any] = {"activeGroupId": active_group_id}
        if group_type is not None:
            body["groupType"] = group_type
        return cast(
            BR.ActiveGroupStatus,
            await self._request("/grouping/activeGroups/status", "GET", body),
        )

    async def get_active_group_product_status(
        self, active_group_id: str, group_type: Optional[BR.GroupType] = None
    ) -> BR.ProductGroupStatus:
        """Retrieve this device's status in an active group."""
        body: Dict[str, Any] = {"activeGroupId": active_group_id}
        if group_type is not None:
            body["groupType"] = group_type
        return cast(
            BR.ProductGroupStatus,
            await self._request("/grouping/activeGroups/productStatus", "GET", body),
        )

    async def leave_active_group(
        self, active_group_id: str, reason: Optional[str] = None
    ) -> Dict[str, Any]:
        """Remove this device from an active group, leaving the others playing."""
        body: Dict[str, Any] = {"activeGroupId": active_group_id}
        if reason is not None:
            body["reason"] = reason
        return await self._request("/grouping/activeGroups/leave", "POST", body)
