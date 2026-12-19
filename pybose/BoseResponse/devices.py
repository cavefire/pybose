"""Connected devices (TV, set-top boxes) controlled by the speaker."""

from typing import List, Literal, TypedDict


# /device/configuredDevices
class DeviceRoutingInfo(TypedDict, total=False):
    availableInputs: List[str]
    cloudProductStateSynced: bool
    input: str
    keymapReceived: bool
    parentId: str


class DeviceConfig(TypedDict, total=False):
    activationKey: str
    friendlyName: str  # FRIENDLY_NAME_*, see Sources.properties.supportedFriendlyNames
    routingInfo: DeviceRoutingInfo
    pin: str
    zipcode: str
    cableProvider: str
    userConfirmation: bool
    sendEnterOnChannel: bool
    displayName: str
    manufacturer: str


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


# TV / universal remote control (A4VDeviceController, /device/...)
# Values are the protobuf enum names the device sends (DeviceControlMessages.proto).
DeviceId = Literal[
    "DEV_ID_TOP", "DEV_ID_US", "TV", "SLOT_0", "SLOT_1", "SLOT_2", "DEV_ID_INVALID"
]


DeviceInputSource = Literal[
    "DEVICE_INPUT_HDMI1",
    "DEVICE_INPUT_HDMI2",
    "DEVICE_INPUT_HDMI3",
    "DEVICE_INPUT_HDMI4",
    "DEVICE_INPUT_HDMI5",
    "DEVICE_INPUT_HDMI6",
    "DEVICE_INPUT_INTERNAL",
    "DEVICE_INPUT_UNKNOWN",
]


# Input names for /device/input/select (VoiceCapabilities.proto HDMIInput).
DeviceInputName = Literal["HDMI1", "HDMI2", "HDMI3", "HDMI4", "HDMI5", "HDMI6"]


PeripheralPowerState = Literal["ON", "OFF"]


ControllableDeviceType = Literal[
    "DEVICE_CONTROL_TYPE_BOSE_SM2",
    "DEVICE_CONTROL_TYPE_ROKU",
    "DEVICE_CONTROL_TYPE_VIZIO",
    "DEVICE_CONTROL_TYPE_APPLE_TV",
    "DEVICE_CONTROL_TYPE_BOSE_RIV",
    "DEVICE_CONTROL_TYPE_ANDROID_TV",
    "DEVICE_CONTROL_TYPE_WEBOS_TV",
    "DEVICE_CONTROL_TYPE_BOSE_SNDBR",
    "DEVICE_CONTROL_TYPE_BOSE_RCVR",
    "DEVICE_CONTROL_TYPE_IR",
    "DEVICE_CONTROL_TYPE_SAMSUNG_TV",
    "DEVICE_CONTROL_TYPE_CEC",
    "DEVICE_CONTROL_TYPE_FIRE_TV",
    "DEVICE_CONTROL_TYPE_CHROMECAST",
    "DEVICE_CONTROL_TYPE_DUMMY",
    "DEVICE_CONTROL_TYPE_UNKNOWN",
]


DeviceCategory = Literal[
    "DEVICE_TYPE_LIST_START",
    "DEVICE_TYPE_TV",
    "DEVICE_TYPE_GAME",
    "DEVICE_TYPE_CBL_SAT",
    "DEVICE_TYPE_BD_DVD",
    "DEVICE_TYPE_STREAMING",
    "DEVICE_TYPE_LIST_END",
]


CecDevicePowerState = Literal[
    "CEC_DEVICE_POWER_UNKNOWN", "CEC_DEVICE_POWER_OFF", "CEC_DEVICE_POWER_ON"
]


class ControllableDeviceNetConfig(TypedDict, total=False):
    ip: str
    domain: str
    host: str
    port: int
    authtoken: str
    name: str
    udn: str
    manufacturer: str
    modelname: str
    controlurl: str
    quicksetstring: str


class ControllableDeviceIrConfig(TypedDict, total=False):
    codeset: str
    keymap: str
    manufacturer: str


class ControllableDeviceCecConfig(TypedDict, total=False):
    vendorId: int
    logical: int
    physical: int
    displayName: str
    power: CecDevicePowerState


class ControllableDevice(TypedDict, total=False):
    controlType: ControllableDeviceType
    deviceType: DeviceCategory
    category: DeviceCategory
    netConfig: ControllableDeviceNetConfig
    irConfig: ControllableDeviceIrConfig
    cecConfig: ControllableDeviceCecConfig
    assumedPort: DeviceRoutingInfo
    activationKey: str


# /device/assumed/TVs and /device/assumed/sources: devices found over HDMI-CEC/network
class AssumedDevices(TypedDict):
    devices: List[ControllableDevice]


# /device/configure/cableInfo takes the same message as DeviceConfiguration.config
DeviceConfigValue = DeviceConfig


# /remote/integration (QuickSet: set up the remote for a TV or other device)
RemoteIntegrationAction = Literal[
    "ACTION_START",
    "ACTION_CANCEL",
    "ACTION_USER_RESPONSE",
    "ACTION_SEND_KEY",
    "ACTION_COMPLETE",
]


RemoteIntegrationResult = Literal[
    "LAST_RESULT_SUCCESS",
    "LAST_RESULT_ERROR",
    "LAST_RESULT_CONTINUE",
    "LAST_RESULT_NONE",
]


class RemoteIntegrationProperties(TypedDict, total=False):
    supportedActions: List[str]
    supportedInputRoutes: List[str]


class RemoteIntegration(TypedDict, total=False):
    sessionActive: bool
    lastResult: RemoteIntegrationResult
    totalKeys: int
    numTested: int
    numCompleted: int
    nextKeyToTest: str
    ciCode: str
    properties: RemoteIntegrationProperties


# /remote/integration/brandList
class RemoteBrandList(TypedDict, total=False):
    brandList: List[str]


# /remote/integration/directEntry
class RemoteDirectEntry(TypedDict, total=False):
    deviceType: str
    brand: str
    model: str
    ciCode: str
    lastResult: RemoteIntegrationResult


# /video/format, /video/source/hpdDelay, /video/source/physicalAddressMode (e.g. Soundbar 700)
VideoFormatValue = Literal["VF_1080p", "VF_720p", "VF_480p", "VF_ANY"]


class VideoFormat(TypedDict, total=False):
    format: VideoFormatValue


class HpdDelayValue(TypedDict, total=False):
    value: int


class HpdDelayProperties(TypedDict, total=False):
    max: int
    min: int
    step: int


class HpdDelay(TypedDict, total=False):
    properties: HpdDelayProperties
    delay: HpdDelayValue


class PhysicalAddressMode(TypedDict, total=False):
    saveAddress: bool
