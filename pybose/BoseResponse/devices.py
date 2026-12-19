"""Connected devices (TV, set-top boxes) controlled by the speaker."""

from typing import List, TypedDict


# /device/configuredDevices
class DeviceRoutingInfo(TypedDict, total=False):
    availableInputs: List[str]
    cloudProductStateSynced: bool
    input: str
    keymapReceived: bool
    parentId: str


class DeviceConfig(TypedDict, total=False):
    activationKey: str
    friendlyName: str
    routingInfo: DeviceRoutingInfo


class DeviceConfigStatus(TypedDict, total=False):
    configType: str
    isCompleted: bool
    isRequired: bool


class DeviceConfiguration(TypedDict, total=False):
    config: DeviceConfig
    id: str
    status: List[DeviceConfigStatus]


class ConfiguredDevices(TypedDict):
    configurations: List[DeviceConfiguration]
