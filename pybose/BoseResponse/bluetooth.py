"""Bluetooth sink and source."""

from typing import List, Literal, TypedDict
from .common import _StrEnum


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


# /bluetooth/macAddr, /bluetooth/sink/macAddr
class BluetoothMacAddress(TypedDict):
    mac: str


# /bluetooth/deviceMode
class BluetoothDeviceMode(TypedDict):
    mode: str  # e.g. NONE, CONNECTABLE


# /bluetooth/source/list
class BluetoothSourceList(TypedDict):
    devices: List[BluetoothDevice]


# /bluetooth/source/profileStatus (notification only)
BluetoothProfileId = Literal[
    "PROFILE_ID_AVRCP",
    "PROFILE_ID_HFAG",
    "PROFILE_ID_A2DP",
    "PROFILE_ID_SPP",
    "PROFILE_ID_BROADCAST_SOURCE",
]


BluetoothProfileState = Literal[
    "PROFILE_DISCONNECTED",
    "PROFILE_DISCONNECTING",
    "PROFILE_CONNECTING",
    "PROFILE_CONNECTED",
    "PROFILE_CONNECTION_TIMEOUT",
    "PROFILE_UNINITIALIZED",
]


class BluetoothProfileConnectionStatus(TypedDict, total=False):
    profile: BluetoothProfileId
    status: BluetoothProfileState


class BluetoothProfileStatus(TypedDict, total=False):
    mac: str
    profile: BluetoothProfileId
    status: BluetoothProfileState
    summary: List[BluetoothProfileConnectionStatus]
