"""System: info, power, timeouts, state, update, time zone, language, voice."""

from typing import List, Literal, TypedDict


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


# System Power Control
class SystemPowerControl(TypedDict):
    power: str


# Battery
class Battery(TypedDict, total=False):
    chargeStatus: str
    chargerConnected: str
    minutesToEmpty: int
    minutesToFull: int
    percent: int
    sufficientChargerConnected: bool
    temperatureState: str


# System timeout
class SystemTimeout(TypedDict):
    noAudio: bool
    noVideo: bool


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


# All statuses the speaker's update service defines.
UpdateStatus = Literal[
    "UP_TO_DATE",
    "CHECKING_FOR_CLOUD_UPDATE",
    "DOWNLOADING",
    "INSTALLATION_PENDING",
    "INSTALLING",
    "ERROR",
    "CHECKING_FOR_LOCAL_UPDATE",  # the default before the first check
    "CANCEL_INSTALLATION_PENDING",
]


# /system/update/status
class SystemUpdateStatus(TypedDict, total=False):
    availableVersion: str  # "0.0.0" while no version is known
    bytesDownloaded: int
    bytesToDownload: int
    currentStatusTimestamp: str
    deadline: str
    deferrable: bool
    estimatedInstallDuration: int
    localUpdate: bool
    pendingUpdate: bool
    percent: int
    previousStatus: UpdateStatus
    previousStatusTimestamp: str
    status: UpdateStatus
    currentVersion: str
    errorMessage: str
    guid: str


# /system/timeZone
class TimeZone(TypedDict):
    timeZone: str


# /system/language
class LanguageProperties(TypedDict, total=False):
    supported_language_codes: List[str]


class Language(TypedDict, total=False):
    code: str
    properties: LanguageProperties


# /voice/settings
class VoiceSetting(TypedDict, total=False):
    enabled: bool
    locale: str
    service: str


class VoiceSettings(TypedDict):
    settings: List[VoiceSetting]
