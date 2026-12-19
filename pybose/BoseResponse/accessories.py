"""Accessories: rear speakers and bass modules."""

from typing import List, Optional, TypedDict


# Accessories
class AccessoryData(TypedDict, total=False):
    available: bool
    configurationStatus: str
    serialnum: str
    type: str
    version: str
    wireless: bool


class AccessoriesFlags(TypedDict, total=False):
    rears: bool
    subs: bool


class Accessories(TypedDict, total=False):
    controllable: AccessoriesFlags
    enabled: AccessoriesFlags
    pairing: bool
    rears: Optional[List[AccessoryData]]
    subs: Optional[List[AccessoryData]]
