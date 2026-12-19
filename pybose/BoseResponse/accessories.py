"""Accessories: rear speakers and bass modules."""

from typing import List, Literal, Optional, TypedDict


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


# /adaptiq (room calibration)
AdaptIQAction = Literal["ACTION_ENTER", "ACTION_CANCEL", "ACTION_ADVANCE", "ACTION_PREVIOUS"]


class AdaptIQProperties(TypedDict, total=False):
    supportedActions: List[str]


class AdaptIQStatus(TypedDict, total=False):
    smState: str  # AIQ_STATE_*, e.g. AIQ_STATE_NOT_RUNNING, AIQ_STATE_MEASURING
    mode: str  # AIQ_MODE_*
    currentLocation: int
    currentSpeaker: str  # AIQ_MEAS_CHANNEL_*
    hpConnected: bool  # headset (microphone) connected
    errorCode: str  # AIQ_ERROR_*
    properties: AdaptIQProperties
