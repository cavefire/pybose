"""Active groups (multi-room)."""

from typing import List, Literal, TypedDict
from .common import _StrEnum


# Active Groups
class ProductStateEnum(_StrEnum):
    """All states the speaker's grouping service defines."""

    OFFLINE = "OFFLINE"
    WAITING = "WAITING"
    JOINED = "JOINED"
    DISABLED = "DISABLED"
    JOINING = "JOINING"
    MASTER = "MASTER"
    EXITING = "EXITING"
    EXITED = "EXITED"  # left the group, but is still listed


class ProductState(TypedDict):
    productId: str
    status: str  # see ProductStateEnum


class ProductRoleEnum(_StrEnum):
    NORMAL = "NORMAL"


class Product(TypedDict):
    productId: str
    role: str  # see ProductRoleEnum; not exhaustive


class ActiveGroup(TypedDict):
    activeGroupId: str
    groupMasterId: str
    # groups: List[???]
    name: str
    productStates: List[ProductState]
    products: List[Product]


# /grouping/activeGroups/status and /productStatus
GroupType = Literal["AD_HOC", "NAMED", "STEREO", "HOME_THEATER"]


GroupProductState = Literal[
    "PUPPET", "MASTER", "JOINING", "OFFLINE", "EXITED", "WAITING", "EXITING", "DISABLED"
]


GroupRole = Literal[
    "NORMAL",
    "STEREO_LEFT",
    "STEREO_RIGHT",
    "SUB",
    "REAR_LEFT",
    "REAR_RIGHT",
    "FRONT_LEFT",
    "FRONT_RIGHT",
    "STANDALONE",
]


class GroupProductStatus(TypedDict, total=False):
    productId: str
    status: GroupProductState
    role: GroupRole


class GroupProduct(TypedDict, total=False):
    productId: str
    role: GroupRole


class GroupReference(TypedDict, total=False):
    groupId: str
    groupType: GroupType


class ActiveGroupStatus(TypedDict, total=False):
    activeGroupId: str
    name: str
    groupMasterId: str
    productStatus: List[GroupProductStatus]
    products: List[GroupProduct]
    groups: List[GroupReference]
    customizedName: bool
    groupType: GroupType


class ProductGroupStatus(TypedDict, total=False):
    productId: str
    status: GroupProductState
    activeGroupId: str
    reason: str
    disabled: bool
