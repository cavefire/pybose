"""Network: interfaces, Wi-Fi, WAN."""

from typing import List, Literal, TypedDict
from .common import _StrEnum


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
