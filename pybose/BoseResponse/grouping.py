"""Active groups (multi-room)."""

from typing import List, TypedDict
from .common import _StrEnum


# Active Groups
class ProductStateEnum(_StrEnum):
    WAITING = "WAITING"
    MASTER = "MASTER"


class ProductState(TypedDict):
    productId: str
    status: str  # see ProductStateEnum; not exhaustive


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
