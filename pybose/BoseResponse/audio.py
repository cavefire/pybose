"""Audio: volume, sound settings and modes, CEC, EQ, input format."""

from typing import List, Literal, Optional, TypedDict
from .common import PersistenceValue, _StrEnum
from .content import ContentItem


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


# /audio/mountOrientation (e.g. Smart Soundbar 300/600)
class MountOrientationProperties(TypedDict, total=False):
    supportedOrientations: List[str]


class MountOrientation(TypedDict, total=False):
    orientation: str
    properties: MountOrientationProperties


# /audio/upmixerSelect (e.g. Smart Soundbar 900)
class UpmixerSelectProperties(TypedDict, total=False):
    supportedValues: List[str]
    supportedPersistence: List[PersistenceValue]


class UpmixerSelect(TypedDict, total=False):
    value: str
    persistence: PersistenceValue
    contentItem: ContentItem
    properties: UpmixerSelectProperties
