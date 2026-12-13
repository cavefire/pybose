from enum import Enum
from typing import Any, TypedDict, List, Literal, Optional, Dict

# The *Enum classes below are str-valued constants (e.g. BR.CecSettingsSupportedValuesEnum.ON);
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


# SystemInfo
class _SystemInfoBase(TypedDict):
    countryCode: str
    defaultName: str
    limitedFeatures: bool
    name: str
    productColor: int
    productId: int
    productName: str
    productType: str
    regionCode: str
    serialNumber: str
    softwareVersion: str
    variantId: int


class SystemInfo(_SystemInfoBase, total=False):
    guid: str


# AudioVolume
class VolumeProperties(TypedDict):
    maxLimit: int
    maxLimitOverride: bool
    minLimit: int
    startupVolume: int
    startupVolumeOverride: bool


class AudioVolume(TypedDict):
    defaultOn: int
    max: int
    min: int
    muted: bool
    properties: VolumeProperties
    value: int


# ContentNowPlaying
class ContentItem(TypedDict, total=False):
    isLocal: bool
    presetable: bool
    source: str
    sourceAccount: str
    containerArt: str
    location: str
    name: str
    type: str


class ContainerCapabilities(TypedDict, total=False):
    favoriteSupported: bool
    ratingsSupported: bool
    repeatSupported: bool
    resumeSupported: bool
    seekRelativeBackwardSupported: bool
    seekRelativeForwardSupported: bool
    shuffleSupported: bool
    skipNextSupported: bool
    skipPreviousSupported: bool


class Container(TypedDict, total=False):
    contentItem: Optional[ContentItem]
    capabilities: Optional[ContainerCapabilities]


class Source(TypedDict, total=False):
    sourceDisplayName: str
    sourceID: str


class Metadata(TypedDict, total=False):
    album: str
    artist: str
    duration: int
    trackName: str


class State(TypedDict, total=False):
    canFavorite: bool
    canPause: bool
    canRate: bool
    canRepeat: bool
    canSeek: bool
    canShuffle: bool
    canSkipNext: bool
    canSkipPrevious: bool
    canStop: bool
    quality: str
    repeat: str
    shuffle: str
    status: str
    timeIntoTrack: int
    timestamp: str


class Track(TypedDict, total=False):
    contentItem: Optional[ContentItem]
    favorite: str
    rating: str


class ContentNowPlaying(TypedDict, total=False):
    collectData: bool
    container: Optional[Container]
    source: Optional[Source]
    initiatorID: str
    metadata: Optional[Metadata]
    state: Optional[State]
    track: Optional[Track]


# System Power Control
class SystemPowerControl(TypedDict):
    power: str


# Sources
class SourceData(TypedDict, total=False):
    accountId: str
    displayName: str
    local: bool
    multiroom: bool
    sourceAccountName: str
    sourceName: str
    status: str
    visible: bool


class SourceProperties(TypedDict, total=False):
    activationKeyRequired: bool
    deviceTypeRequired: bool
    friendlyNameRequired: bool
    inputRouteRequired: bool
    supportedActivationKeys: List[str]
    supportedDeviceTypes: List[str]
    supportedFriendlyNames: List[str]
    supportedInputRoutes: List[str]


class Sources(TypedDict):
    properties: SourceProperties
    sources: List[SourceData]


# Audio
class AudioProperties(TypedDict, total=False):
    max: int
    min: int
    step: int
    supportedPersistence: List[PersistenceValue]


class Audio(TypedDict, total=False):
    persistence: PersistenceValue
    properties: Optional[AudioProperties]
    value: int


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


# Battery
class Battery(TypedDict, total=False):
    chargeStatus: str
    chargerConnected: str
    minutesToEmpty: int
    minutesToFull: int
    percent: int
    sufficientChargerConnected: bool
    temperatureState: str


# AudioMode
class AudioModeProperties(TypedDict, total=False):
    supportedPersistence: List[PersistenceValue]
    supportedValues: List[str]


class AudioMode(TypedDict):
    persistence: PersistenceValue
    properties: AudioModeProperties
    value: str


# Dual Mono Settings
class DualMonoSettingsProperties(TypedDict, total=False):
    supportedValues: List[str]


class DualMonoSettings(TypedDict):
    value: str
    properties: DualMonoSettingsProperties


# Rebroadcast Latency Mode
class RebroadcastLatencyModeProperties(TypedDict, total=False):
    supportedModes: List[str]


class RebroadcastLatencyMode(TypedDict):
    mode: str
    properties: RebroadcastLatencyModeProperties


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


# System timeout
class SystemTimeout(TypedDict):
    noAudio: bool
    noVideo: bool


# CEC Settings
class CecSettingsSupportedValuesEnum(_StrEnum):
    ON = "ON"
    OFF = "OFF"
    ALTERNATE_ON = "ALTERNATE_ON"
    ALTMODE_3 = "ALTMODE_3"
    ALTMODE_4 = "ALTMODE_4"
    ALTMODE_5 = "ALTMODE_5"
    ALTMODE_6 = "ALTMODE_6"
    ALTMODE_7 = "ALTMODE_7"


CecMode = Literal[
    "ON", "OFF", "ALTERNATE_ON", "ALTMODE_3", "ALTMODE_4", "ALTMODE_5", "ALTMODE_6", "ALTMODE_7"
]


class CecSettingsProperties(TypedDict, total=False):
    supportedModes: List[CecMode]


class CecSettings(TypedDict):
    mode: CecMode
    properties: CecSettingsProperties


# Product Settings
class PresetMetadata(TypedDict):
    accountID: str
    image: str
    name: str
    subType: str


class PresetContentItem(TypedDict):
    containerArt: str
    location: str
    name: str
    presetable: bool
    source: str
    sourceAccount: str
    type: str


class PresetActionPayload(TypedDict):
    contentItem: PresetContentItem


class PresetAction(TypedDict):
    actionType: str
    metadata: PresetMetadata
    payload: PresetActionPayload


class Preset(TypedDict):
    actions: List[PresetAction]


class Presets(TypedDict):
    presets: Dict[str, Preset]


class ProductProperties(TypedDict):
    supportedLanguages: List[str]


class ProductSettings(TypedDict):
    language: str
    ntpSyncDone: bool
    presets: Presets
    productName: str
    properties: ProductProperties
    timeformat: str
    timezone: str


class NetworkStateEnum(_StrEnum):
    DOWN = "DOWN"
    UP = "UP"


class NetworkTypeEnum(_StrEnum):
    WIRED_USB = "WIRED_USB"
    WIRED_ETH = "WIRED_ETH"
    WIRELESS = "WIRELESS"


class IpInfo(TypedDict):
    ipAddress: str
    subnetMask: str


NetworkState = Literal["DOWN", "UP"]
NetworkType = Literal["WIRED_USB", "WIRED_ETH", "WIRELESS"]


class _NetworkInterfaceBase(TypedDict):
    macAddress: str
    name: str
    state: NetworkState
    type: NetworkType


class NetworkInterface(_NetworkInterfaceBase, total=False):
    ipInfo: IpInfo  # absent while the interface is down


class NetworkStatus(TypedDict):
    interfaces: List[NetworkInterface]
    isPrimaryUp: bool
    primary: str
    primaryIpAddress: str


# Bluetooth Device
class BluetoothDevice(TypedDict):
    deviceClass: str
    mac: str
    name: str


# Bluetooth Sink List
class BluetoothSinkList(TypedDict):
    devices: List[BluetoothDevice]


# Bluetooth Sink Status
class BluetoothSinkStatusEnum(_StrEnum):
    APP_INACTIVE = "APP_INACTIVE"
    APP_PAIRABLE = "APP_PAIRABLE"
    APP_CONNECTED = "APP_CONNECTED"
    DEVICE_CONNECTING = "DEVICE_CONNECTING"
    DEVICE_DISCONNECTING = "DEVICE_DISCONNECTING"
    DEVICE_CONNECTED = "DEVICE_CONNECTED"
    DEVICE_DISCONNECTED = "DEVICE_DISCONNECTED"


BluetoothSinkStatusValue = Literal[
    "APP_INACTIVE",
    "APP_PAIRABLE",
    "APP_CONNECTED",
    "DEVICE_CONNECTING",
    "DEVICE_DISCONNECTING",
    "DEVICE_CONNECTED",
    "DEVICE_DISCONNECTED",
]


class BluetoothSinkStatus(TypedDict, total=False):
    activeDevice: str
    devices: List[BluetoothDevice]
    status: BluetoothSinkStatusValue


# Bluetooth Source Status
class BluetoothSourceStatus(TypedDict):
    devices: List[BluetoothDevice]


# Bluetooth Connection Status (for notifications)
class BluetoothConnectionStatusEnum(_StrEnum):
    DEVICE_CONNECTING = "DEVICE_CONNECTING"
    DEVICE_DISCONNECTING = "DEVICE_DISCONNECTING"
    DEVICE_CONNECTED = "DEVICE_CONNECTED"
    DEVICE_DISCONNECTED = "DEVICE_DISCONNECTED"


class BluetoothConnectionStatus(TypedDict):
    deviceClass: str
    mac: str
    name: str
    status: Literal[
        "DEVICE_CONNECTING", "DEVICE_DISCONNECTING", "DEVICE_CONNECTED", "DEVICE_DISCONNECTED"
    ]


# Bluetooth Pair Status (for notifications)
class BluetoothPairStatusEnum(_StrEnum):
    PAIRING = "PAIRING"
    PAIRED = "PAIRED"
    UNPAIRED = "UNPAIRED"


class BluetoothPairStatus(TypedDict):
    mac: str
    status: Literal["PAIRING", "PAIRED", "UNPAIRED"]


# WiFi Status
class WifiStateEnum(_StrEnum):
    WIFI_STATION_CONNECTED = "WIFI_STATION_CONNECTED"
    WIFI_STATION_DISCONNECTED = "WIFI_STATION_DISCONNECTED"


class _WifiStatusBase(TypedDict):
    frequencyKhz: int
    signalDbm: int
    signalDbmLevel: str
    ssid: str
    state: str  # see WifiStateEnum; not exhaustive


class WifiStatus(_WifiStatusBase, total=False):
    radioBand: str  # e.g. "WIFI_RADIO_BAND_5GHZ"


# /audio/subwooferPolarity
SubwooferPolarityValue = Literal["POLARITY_IN_PHASE", "POLARITY_OUT_OF_PHASE"]


class SubwooferPolarityProperties(TypedDict, total=False):
    supportedPolarity: List[SubwooferPolarityValue]


class SubwooferPolarity(TypedDict, total=False):
    properties: SubwooferPolarityProperties
    value: SubwooferPolarityValue


# /audio/autoVolume (values: NORMAL, AUTO) and /audio/contentType
# (values: UNSPECIFIED, AUDIO, VIDEO) share the shape of /audio/mode.
AudioChoice = AudioMode


# /audio/eqSelect
class EqSelectProperties(TypedDict, total=False):
    supportedModes: List[str]  # e.g. EQ_OFF, EQ_RETAIL_A, EQ_RETAIL_B, EQ_AIQ_A


class EqSelect(TypedDict, total=False):
    mode: str
    properties: EqSelectProperties
    storedEQValid: bool


# /audio/format
class AudioFormat(TypedDict, total=False):
    channels: str
    format: str
    type: str  # e.g. AUDIO_FORMAT_UNKNOWN


# /system/power/mode/opticalAutoWake, /system/power/mode/tvAudioPriority
class EnabledSetting(TypedDict):
    enabled: bool


# /system/power/macro
class PowerMacro(TypedDict):
    enabled: bool
    powerOnTv: bool


# /system/productName
class ProductName(TypedDict):
    name: str


# /system/state (e.g. IDLE, NETWORK_STANDBY) and /operationalModeState (e.g. ON_MAIN)
class SystemState(TypedDict):
    state: str


# /system/update/status
class SystemUpdateStatus(TypedDict, total=False):
    availableVersion: str
    bytesDownloaded: int
    bytesToDownload: int
    currentStatusTimestamp: str
    deadline: str
    deferrable: bool
    estimatedInstallDuration: int
    localUpdate: bool
    pendingUpdate: bool
    percent: int
    previousStatus: str
    previousStatusTimestamp: str
    status: str  # e.g. UP_TO_DATE, CHECKING_FOR_CLOUD_UPDATE


# /cast/settings
class CastSettings(TypedDict, total=False):
    collectData: bool
    isEnable: bool


# /ui/lightbar
class LightbarValue(TypedDict, total=False):
    repeat: bool
    transition: str
    value: str


class LightbarProperties(TypedDict, total=False):
    supportedTransitions: List[str]
    supportedValues: List[str]


class Lightbar(TypedDict, total=False):
    currentValue: LightbarValue  # absent when no animation is active
    properties: LightbarProperties


# /system/timeZone
class TimeZone(TypedDict):
    timeZone: str


# /system/language
class LanguageProperties(TypedDict, total=False):
    supported_language_codes: List[str]


class Language(TypedDict, total=False):
    code: str
    properties: LanguageProperties


# /network/wanStatus
class WanStatus(TypedDict):
    isConnected: bool


# /network/wifi/profile
class WifiProfile(TypedDict, total=False):
    bssid: str
    doNotPersist: bool
    hidden: bool
    security: str
    ssid: str


class WifiProfiles(TypedDict):
    profiles: List[WifiProfile]


# /voice/settings
class VoiceSetting(TypedDict, total=False):
    enabled: bool
    locale: str
    service: str


class VoiceSettings(TypedDict):
    settings: List[VoiceSetting]


# /bluetooth/macAddr, /bluetooth/sink/macAddr
class BluetoothMacAddress(TypedDict):
    mac: str


# /bluetooth/deviceMode
class BluetoothDeviceMode(TypedDict):
    mode: str  # e.g. NONE, CONNECTABLE


# /bluetooth/source/list
class BluetoothSourceList(TypedDict):
    devices: List[BluetoothDevice]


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


# /content/nowPlaying/shuffle and /repeat
ShuffleValue = Literal["ON", "OFF"]
RepeatValue = Literal["ONE", "ALL", "OFF"]
