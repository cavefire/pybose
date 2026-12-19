"""Shared building blocks: str enums, message envelope, capabilities."""

from enum import Enum
from typing import Any, Dict, List, Literal, TypedDict

# The *Enum classes are str-valued constants (e.g. BR.CecSettingsSupportedValuesEnum.ON);
# they compare equal to the plain strings the device sends. TypedDict fields use the matching
# Literal aliases, because parsed JSON contains plain strings, not Enum instances.


PersistenceValue = Literal["SESSION", "GLOBAL", "CONTENT_ITEM"]


class _StrEnum(str, Enum):
    def __str__(self) -> str:
        return str.__str__(self)

    def __format__(self, format_spec: str) -> str:
        return str.__format__(self, format_spec)


class BoseHeaderMsgTypeEnum(_StrEnum):
    REQUEST = "REQUEST"
    RESPONSE = "RESPONSE"
    NOTIFY = "NOTIFY"


BoseHeaderMsgType = Literal["REQUEST", "RESPONSE", "NOTIFY"]


class BoseHeader(TypedDict, total=False):
    # Requests, responses and notifications each carry a different subset of these keys.
    device: str
    resource: str
    method: str
    msgtype: BoseHeaderMsgType
    reqID: int
    version: float
    status: int
    token: str
    targetGuid: str
    userAgent: str


class BoseError(TypedDict, total=False):
    code: int
    subcode: int
    message: str
    guid: str


class _BoseMessageBase(TypedDict):
    header: BoseHeader


class BoseMessage(_BoseMessageBase, total=False):
    body: Dict[str, Any]
    error: BoseError


# Capabilities
class CapabilityEndpoint(TypedDict):
    endpoint: str


class CapabilityGroup(TypedDict):
    apiGroup: str
    endpoints: List[CapabilityEndpoint]
    version: float


class Capabilities(TypedDict):
    group: list[CapabilityGroup]
