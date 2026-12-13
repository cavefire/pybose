"""
Bose Speaker control using its WebSocket (like the BOSE app)

In order to control the device locally, you need to obtain the control token and device ID.
The control token is acquired from the online BOSE API (using BoseAuth.py), while the device ID
is obtained by discovering the device on the local network (using BoseDiscovery.py).

Note: The token is only valid for a limited time and does not renew automatically.
You may need to refetch the token periodically.
"""

from __future__ import annotations
import json
import asyncio
import logging
from ssl import SSLContext, CERT_NONE, PROTOCOL_TLS_CLIENT
import websockets
from threading import Event
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Union, cast
from pybose.BoseAuth import BoseAuth

if TYPE_CHECKING:
    from websockets.asyncio.client import ClientConnection
    from websockets.typing import Subprotocol

from . import BoseResponse as BR

_LOGGER = logging.getLogger(__name__)

# Default resources subscribed when connecting (same as in the BOSE app)
# Settings handled by get_audio_setting / set_audio_setting (all share the BR.Audio shape).
# Which of them a device supports is reported by its capabilities.
AUDIO_SETTINGS: List[str] = [
    "bass",
    "treble",
    "center",
    "subwooferGain",
    "surround",
    "height",
    "avSync",
    "midrange",
    "gainOffset",
    "surroundDelay",
]

DEFAULT_SUBSCRIBE_RESOURCES: List[str] = [
    "/bluetooth/sink/list",
    "/system/power/control",
    "/audio/avSync",
    "/bluetooth/source/list",
    "/audio/bass",
    "/device/assumed/TVs",
    "/network/wifi/siteScan",
    "/system/update/start",
    "/system/update/status",
    "/bluetooth/sink/macAddr",
    "/content/nowPlaying/rating",
    "/bluetooth/source/stopScan",
    "/system/setup",
    "/homekit/info",
    "/bluetooth/source/pairStatus",
    "/device/configuredDevices",
    "/bluetooth/source/status",
    "/cast/teardown",
    "/bluetooth/sink/status",
    "/cast/setup",
    "/cec",
    "/cloudSync",
    "/system/challenge",
    "/bluetooth/sink/remove",
    "/bluetooth/source/connect",
    "/remote/integration/brandList",
    "/subscription",
    "/network/status",
    "/bluetooth/source/scanResult",
    "/content/playbackRequest",
    "/audio/eqSelect",
    "/audio/height",
    "/content/transportControl",
    "/grouping/activeGroups",
    "/audio/mode",
    "/bluetooth/source/pair",
    "/bluetooth/source/capability",
    "/bluetooth/source/disconnect",
    "/audio/subwooferGain",
    "/voice/setup/start",
    "/audio/center",
    "/network/wifi/status",
    "/content/nowPlaying/repeat",
    "/system/sources",
    "/content/nowPlaying",
    "/system/power/macro",
    "/bluetooth/sink/pairable",
    "/network/wifi/profile",
    "/cast/settings",
    "/audio/zone",
    "/content/nowPlaying/shuffle",
    "/bluetooth/source/capabilitySettings",
    "/remote/integration",
    "/audio/surround",
    "/accessories",
    "/audio/treble",
    "/adaptiq",
    "/accessories/playTones",
    "/system/power/timeouts",
    "/audio/dualMonoSelect",
    "/system/info",
    "/system/sources/status",
    "/audio/rebroadcastLatency/mode",
    "/audio/format",
    "/bluetooth/source/connectionStatus",
    "/system/power/mode/opticalAutoWake",
    "/content/nowPlaying/favorite",
    "/system/productSettings",
    "/bluetooth/sink/connectionStatus",
    "/bluetooth/source/remove",
    "/audio/autoVolume",
    "/system/capabilities",
    "/audio/volume/increment",
    "/bluetooth/sink/connect",
    "/bluetooth/source/volume",
    "/bluetooth/sink/disconnect",
    "/system/reset",
    "/audio/volume/decrement",
    "/audio/volume",
    "/remote/integration/directEntry",
    "/device/configure",
    "/device/setup",
    "/bluetooth/source/scan",
    "/voice/settings",
    "/system/activated",
    "/audio/midrange",
    "/audio/gainOffset",
    "/audio/surroundDelay",
    "/audio/subwooferPolarity",
    "/audio/contentType",
    "/system/power/mode/tvAudioPriority",
    "/system/productName",
    "/system/state",
    "/operationalModeState",
    "/system/timeZone",
    "/system/language",
    "/ui/lightbar",
    "/network/wanStatus",
    "/bluetooth/macAddr",
    "/bluetooth/deviceMode",
]


# A speaker whose clock runs slightly behind rejects a freshly issued token
# with "JWT not before check failed" until its clock passes the token's nbf
# claim, so such requests are retried for a few seconds before giving up.
JWT_NOT_BEFORE_RETRIES = 3
JWT_NOT_BEFORE_RETRY_DELAY = 2

# A speaker simply stays quiet about requests it cannot answer (offline, in
# standby, or asked for a resource it does not implement), so every request
# stops waiting for its response after this many seconds instead of forever.
DEFAULT_REQUEST_TIMEOUT = 30


class BoseSpeaker:
    def __init__(
        self,
        host: str,
        device_id: Optional[str] = None,
        version: int = 1,
        auto_reconnect: bool = True,
        bose_auth: Optional[BoseAuth] = None,
        on_exception: Optional[Callable[[Exception], None]] = None,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
    ) -> None:
        self._device_id: Optional[str] = device_id
        self._request_timeout: float = request_timeout
        self._host: str = host
        self._version: int = version
        self._websocket: Optional[ClientConnection] = None
        self._ssl_context: SSLContext = SSLContext(PROTOCOL_TLS_CLIENT)
        self._ssl_context.check_hostname = False
        self._ssl_context.verify_mode = CERT_NONE
        self._subprotocol: str = "eco2"
        self._req_id: int = 1
        self._url: str = f"wss://{self._host}:8082/?product=Madrid-iOS:31019F02-F01F-4E73-B495-B96D33AD3664"
        self._responses: List[BR.BoseMessage] = []
        self._stop_event: Event = Event()
        self._receiver_task: Optional[asyncio.Task] = None
        self._receivers: Dict[int, Callable[[BR.BoseMessage], None]] = {}
        self._subscribed_resources: List[str] = []
        self._message_queue: asyncio.Queue = asyncio.Queue()
        self._capabilities: Optional[BR.Capabilities] = None
        self._auto_reconnect = auto_reconnect
        self._bose_auth: Optional[BoseAuth] = bose_auth
        self._on_exception = on_exception
        self._connected = False
        self._connecting: Optional[asyncio.Task] = None

    async def connect(self) -> None:
        """Connect to the WebSocket and start the receiver loop.

        A connection loss is noticed by the receiver loop and by requests at
        the same time, and each reconnects. Calls made while a connect is
        running wait for it instead of starting another one, which would leave
        two receivers reading one socket.
        """
        connecting = self._connecting
        if connecting is not None and not connecting.done():
            if connecting is asyncio.current_task():
                # A request made by this connect lost the connection. Waiting
                # for the running connect would mean waiting for ourselves.
                await self._connect()
            else:
                await asyncio.shield(connecting)
            return

        self._connecting = asyncio.ensure_future(self._connect())
        try:
            await asyncio.shield(self._connecting)
        finally:
            if self._connecting is not None and self._connecting.done():
                self._connecting = None

    async def _connect(self) -> None:
        """Open the WebSocket, start the receiver loop and read the capabilities."""
        await self.disconnect()
        self._websocket = await websockets.connect(
            self._url,
            subprotocols=[cast("Subprotocol", self._subprotocol)],
            ssl=self._ssl_context,
        )
        _LOGGER.info("WebSocket connection established.")
        self._stop_event.clear()
        self._receiver_task = asyncio.create_task(self._receiver_loop())
        try:
            if self._subscribed_resources:
                _LOGGER.debug("Subscribing to resources from previous session.")
                await self.subscribe(self._subscribed_resources)
            await self.get_capabilities()
        except BaseException:
            # Without this a failed connect (a rejected token, a timeout) left
            # the socket and its receiver task running on every attempt.
            await self.disconnect()
            raise
        self._connected = True

    async def disconnect(self) -> None:
        """Stop the receiver loop and close the WebSocket connection."""
        self._stop_event.set()
        # Close the socket first: the receiver loop is blocked in recv() and only returns once the connection is gone.
        if self._websocket:
            await self._websocket.close()
        current_task = asyncio.current_task()
        if self._receiver_task and self._receiver_task != current_task:
            await self._receiver_task
        _LOGGER.info("WebSocket connection closed.")
        self._connected = False

    def attach_receiver(self, callback: Callable[[BR.BoseMessage], None]) -> int:
        """Attach a callback to receive unsolicited messages."""
        receiver_id = max(self._receivers.keys(), default=0) + 1
        self._receivers[receiver_id] = callback
        return receiver_id

    def detach_receiver(self, receiver_id: int) -> None:
        """Detach a previously attached receiver."""
        self._receivers.pop(receiver_id, None)

    def _require_websocket(self) -> ClientConnection:
        """Return the open WebSocket or raise if connect() has not been called."""
        if self._websocket is None:
            raise BoseNotConnectedException()
        return self._websocket

    def _get_access_token(self) -> str:
        """Return the cached access token of the configured BoseAuth."""
        if self._bose_auth is not None and self._bose_auth.uses_empty_token:
            return ""
        cached = self._bose_auth.getCachedToken() if self._bose_auth else None
        token = cached.get("access_token") if cached else None
        if not token:
            raise BoseAuthMissingException()
        return token

    async def _request(
        self,
        resource: str,
        method: str,
        body: Optional[Dict[str, Any]] = None,
        withHeaders: bool = False,
        waitForResponse: bool = True,
        version: Optional[int] = None,
        checkCapabilities: bool = True,
        timeout: Optional[float] = None,
        _attempt: int = 0,
    ) -> Dict[str, Any]:
        """Send a request over the WebSocket and wait for the matching response.

        Returns the response body, or the whole message if withHeaders is True.
        """
        if body is None:
            body = {}

        token: str = self._get_access_token()
        req_id: int = self._req_id
        self._req_id += 1

        version = version if version is not None else self._version

        ex: Exception
        if checkCapabilities and not self.has_capability(resource):
            ex = BoseFunctionNotSupportedException(
                f"Resource {resource} is not supported by the device."
            )
            if self._on_exception:
                self._on_exception(ex)
            raise ex

        header: BR.BoseHeader = {
            "device": self._device_id or "",
            "method": method,
            "msgtype": "REQUEST",
            "reqID": req_id,
            "resource": resource,
            "status": 200,
            "token": token,
            "version": version,
        }
        message: BR.BoseMessage = {"body": body, "header": header}

        if self._device_id is None:
            await self._message_queue.put(message)
            _LOGGER.debug(
                f"Waiting for deviceID. Queued message: {json.dumps(message, indent=4)}"
            )
        else:
            try:
                await self._require_websocket().send(json.dumps(message))
            except websockets.ConnectionClosed:
                self._connected = False
                if self._auto_reconnect:
                    _LOGGER.warning(
                        "WebSocket connection is closed. Reconnecting before sending message."
                    )
                    await self.connect()
                    await self._require_websocket().send(json.dumps(message))
                else:
                    _LOGGER.error(
                        "WebSocket connection is closed. Cannot send message."
                    )
                    ex = Exception(
                        "WebSocket connection is closed. Cannot send message."
                    )
                    if self._on_exception:
                        self._on_exception(ex)
                    raise ex

            _LOGGER.debug(f"Sent message: {json.dumps(message, indent=4)}")

        if not waitForResponse:
            return {}

        if timeout is None:
            timeout = self._request_timeout
        deadline = asyncio.get_running_loop().time() + timeout

        while True:
            for response in self._responses:
                resp_header = response.get("header", {})
                if (
                    resp_header.get("msgtype") == BR.BoseHeaderMsgTypeEnum.RESPONSE
                    and resp_header.get("reqID") == req_id
                ):
                    self._responses.remove(response)
                    status = resp_header.get("status")
                    if status is None:
                        ex = BoseRequestException(
                            method,
                            resource,
                            body,
                            999,
                            999,
                            f"pybose could not parse the message: {response}",
                        )
                        if self._on_exception:
                            self._on_exception(ex)
                        raise ex
                    if status != 200:
                        error: BR.BoseError = response.get("error") or {}
                        if (
                            status == 401
                            and _attempt < JWT_NOT_BEFORE_RETRIES
                            and "not before" in str(error.get("message", "")).lower()
                        ):
                            # Expected and handled; only the final failure is raised.
                            _LOGGER.debug(
                                "Speaker rejected the token for '%s %s' as not yet valid (clock skew), retrying in %s seconds",
                                method,
                                resource,
                                JWT_NOT_BEFORE_RETRY_DELAY,
                            )
                            await asyncio.sleep(JWT_NOT_BEFORE_RETRY_DELAY)
                            return await self._request(
                                resource,
                                method,
                                body,
                                withHeaders,
                                waitForResponse,
                                version,
                                checkCapabilities,
                                timeout=timeout,
                                _attempt=_attempt + 1,
                            )
                        ex = BoseRequestException(
                            method,
                            resource,
                            body,
                            status,
                            error.get("code", 999),
                            error.get(
                                "message",
                                f"pybose could not determine the error, but status code is {status}",
                            ),
                        )
                        if self._on_exception:
                            self._on_exception(ex)
                        raise ex
                    if withHeaders:
                        return cast(Dict[str, Any], response)
                    return response.get("body", {})
            if asyncio.get_running_loop().time() >= deadline:
                ex = BoseRequestException(
                    method,
                    resource,
                    body,
                    408,
                    408,
                    f"no response from the speaker within {timeout} seconds",
                )
                if self._on_exception:
                    self._on_exception(ex)
                raise ex
            await asyncio.sleep(0.1)

    async def _receiver_loop(self) -> None:
        """Continuously receive and process messages from the WebSocket."""
        try:
            while not self._stop_event.is_set():
                message = await self._require_websocket().recv()
                self._connected = True
                _LOGGER.debug(f"Received message: {message!s}")
                parsed_message: BR.BoseMessage = json.loads(message)
                header: BR.BoseHeader = parsed_message.get("header", {})
                if header.get("device") is not None and self._device_id is None:
                    self._device_id = header["device"]
                    _LOGGER.debug(
                        f"Received first message from device. Device ID: {self._device_id}"
                    )
                    _LOGGER.debug(
                        f"Sending {self._message_queue.qsize()} queued messages."
                    )
                    while not self._message_queue.empty():
                        queued_msg = await self._message_queue.get()
                        queued_msg["header"]["device"] = self._device_id
                        await self._require_websocket().send(json.dumps(queued_msg))
                if (
                    header.get("msgtype") == BR.BoseHeaderMsgTypeEnum.RESPONSE
                    and header.get("reqID") is not None
                ):
                    _LOGGER.debug(f"Response received for reqID: {header['reqID']}")
                    self._responses.append(parsed_message)
                else:
                    # A copy: a receiver may attach or detach receivers. One that
                    # raises must not end the loop and with it all updates.
                    for receiver in list(self._receivers.values()):
                        try:
                            receiver(parsed_message)
                        except Exception:
                            _LOGGER.exception("Error in a message receiver")
        except websockets.ConnectionClosed:
            if self._stop_event.is_set():
                # Closed by disconnect(); do not treat it as a lost connection.
                return
            _LOGGER.warning("WebSocket connection lost.")
            if self._auto_reconnect:
                _LOGGER.info("Reconnecting...")
                asyncio.create_task(self.connect())
            else:
                _LOGGER.error("WebSocket connection closed.")
        except Exception as e:
            if not self._stop_event.is_set():
                _LOGGER.error(f"Error in receiver loop: {e}")

    async def get_capabilities(self) -> BR.Capabilities:
        """Retrieve the device capabilities."""
        self._capabilities = cast(
            BR.Capabilities,
            await self._request("/system/capabilities", "GET", checkCapabilities=False),
        )
        return self._capabilities

    def has_capability(self, endpoint: str) -> bool:
        """Return True if the device has the specified capability."""
        if self._capabilities is None:
            ex = BoseCapabilitiesNotLoadedException()
            if self._on_exception:
                self._on_exception(ex)
            raise ex
        groups: List[BR.CapabilityGroup] = self._capabilities.get("group", [])
        endpoints: List[str] = [
            ep["endpoint"] for group in groups for ep in group.get("endpoints", [])
        ]
        return endpoint in endpoints

    async def get_system_info(self) -> BR.SystemInfo:
        """Retrieve system information."""
        return cast(BR.SystemInfo, await self._request("/system/info", "GET"))

    async def get_audio_volume(self) -> BR.AudioVolume:
        """Retrieve the current audio volume."""
        return cast(BR.AudioVolume, await self._request("/audio/volume", "GET"))

    async def set_audio_volume(self, volume: int) -> BR.AudioVolume:
        """Set the audio volume to the specified value."""
        body = {"value": volume}
        return cast(BR.AudioVolume, await self._request("/audio/volume", "PUT", body))

    async def set_audio_volume_muted(self, muted: bool) -> BR.AudioVolume:
        """Set the audio volume muted state."""
        body = {"muted": muted}
        return cast(BR.AudioVolume, await self._request("/audio/volume", "PUT", body))

    async def get_now_playing(self) -> BR.ContentNowPlaying:
        """Retrieve the currently playing content."""
        return cast(
            BR.ContentNowPlaying, await self._request("/content/nowPlaying", "GET")
        )

    async def get_bluetooth_source_status(self) -> BR.BluetoothSourceStatus:
        """Retrieve Bluetooth source status."""
        return await self._request("/bluetooth/source/status", "GET")  # type: ignore

    async def get_bluetooth_sink_status(self) -> BR.BluetoothSinkStatus:
        """Retrieve Bluetooth sink status."""
        return await self._request("/bluetooth/sink/status", "GET")  # type: ignore

    async def get_bluetooth_sink_list(self) -> BR.BluetoothSinkList:
        """Retrieve list of Bluetooth sink devices."""
        return await self._request("/bluetooth/sink/list", "GET")  # type: ignore

    async def set_bluetooth_sink_pairable(self) -> None:
        """Make the device pairable for Bluetooth connections."""
        await self._request("/bluetooth/sink/pairable", "POST", withHeaders=True)

    async def connect_bluetooth_sink_device(self, mac_address: str) -> None:
        """Connect to a specific Bluetooth sink device by MAC address."""
        body = {"mac": mac_address}
        await self._request("/bluetooth/sink/connect", "POST", body, withHeaders=True)

    async def disconnect_bluetooth_sink_device(self, mac_address: str) -> None:
        """Disconnect from a specific Bluetooth sink device by MAC address."""
        body = {"mac": mac_address}
        await self._request(
            "/bluetooth/sink/disconnect", "POST", body, withHeaders=True
        )

    async def remove_bluetooth_sink_device(self, mac_address: str) -> None:
        """Remove (unpair) a specific Bluetooth sink device by MAC address."""
        body = {"mac": mac_address}
        await self._request("/bluetooth/sink/remove", "POST", body, withHeaders=True)

    async def get_power_state(self) -> BR.SystemPowerControl:
        """Retrieve the power state of the device."""
        return cast(
            BR.SystemPowerControl, await self._request("/system/power/control", "GET")
        )

    async def set_power_state(self, state: bool) -> None:
        """Set the device power state."""
        body = {"power": "ON" if state else "OFF"}
        await self._request("/system/power/control", "POST", body)

    async def _control_transport(self, control: str) -> BR.ContentNowPlaying:
        """Send a transport control command."""
        body = {"state": control}
        return cast(
            BR.ContentNowPlaying,
            await self._request("/content/transportControl", "PUT", body),
        )

    async def pause(self) -> BR.ContentNowPlaying:
        """Pause playback."""
        return await self._control_transport("PAUSE")

    async def play(self) -> BR.ContentNowPlaying:
        """Resume playback."""
        return await self._control_transport("PLAY")

    async def skip_next(self) -> BR.ContentNowPlaying:
        """Skip to the next item."""
        return await self._control_transport("SKIPNEXT")

    async def skip_previous(self) -> BR.ContentNowPlaying:
        """Skip to the previous item."""
        return await self._control_transport("SKIPPREVIOUS")

    async def seek(self, position: Union[float, int]) -> BR.ContentNowPlaying:
        """Seek to a specified position (in seconds)."""
        body = {"position": position, "state": "SEEK"}
        return cast(
            BR.ContentNowPlaying,
            await self._request("/content/transportControl", "PUT", body),
        )

    async def request_playback_preset(
        self, preset: BR.Preset, initiator_id: str
    ) -> Dict[str, Any]:
        """Request a playback preset."""
        content_item = preset["actions"][0]["payload"]["contentItem"]
        body = {
            "source": content_item.get("source"),
            "initiatorID": initiator_id,
            "sourceAccount": content_item.get("sourceAccount"),
            "preset": {
                "location": content_item.get("location"),
                "name": content_item.get("name"),
                "containerArt": content_item.get("containerArt"),
                "presetable": content_item.get("presetable"),
                "type": content_item.get("type"),
            },
        }
        return await self._request("/content/playbackRequest", "POST", body)

    def get_device_id(self) -> Optional[str]:
        """Return the device ID (if available)."""
        return self._device_id

    async def subscribe(
        self, resources: List[str] = DEFAULT_SUBSCRIBE_RESOURCES
    ) -> Dict[str, Any]:
        """Subscribe to a list of resources."""
        body = {
            "notifications": [
                {"resource": resource, "version": 1} for resource in resources
            ]
        }
        self._subscribed_resources = resources
        return await self._request("/subscription", "PUT", body, version=2)

    async def switch_tv_source(self) -> BR.ContentNowPlaying:
        """Switch the speaker’s source to TV."""
        return await self.set_source("PRODUCT", "TV")

    async def set_source(self, source: str, sourceAccount: str) -> BR.ContentNowPlaying:
        """Set the playback source."""
        body = {"source": source, "sourceAccount": sourceAccount}
        return cast(
            BR.ContentNowPlaying,
            await self._request("/content/playbackRequest", "POST", body),
        )

    async def get_sources(self) -> BR.Sources:
        """Retrieve available sources."""
        return cast(BR.Sources, await self._request("/system/sources", "GET"))

    async def get_audio_setting(self, option: str) -> BR.Audio:
        """Retrieve an audio setting value (one of AUDIO_SETTINGS)."""
        if option not in AUDIO_SETTINGS:
            ex = BoseInvalidAudioSettingException(option)
            if self._on_exception:
                self._on_exception(ex)
            raise ex
        return cast(BR.Audio, await self._request("/audio/" + option, "GET"))

    async def set_audio_setting(self, option: str, value: int) -> BR.Audio:
        """Set an audio setting value (one of AUDIO_SETTINGS)."""
        if option not in AUDIO_SETTINGS:
            ex = BoseInvalidAudioSettingException(option)
            if self._on_exception:
                self._on_exception(ex)
            raise ex
        return cast(
            BR.Audio, await self._request("/audio/" + option, "POST", {"value": value})
        )

    async def get_accessories(self) -> BR.Accessories:
        """Retrieve accessories information."""
        return cast(BR.Accessories, await self._request("/accessories", "GET"))

    async def put_accessories(
        self, subs_enabled: Optional[bool] = None, rears_enabled: Optional[bool] = None
    ) -> BR.Accessories:
        """Enable or disable the sub and rear accessories.

        A value left as None keeps the device's current setting.
        """
        if subs_enabled is None or rears_enabled is None:
            enabled = (await self.get_accessories()).get("enabled", {})
            if subs_enabled is None:
                subs_enabled = enabled.get("subs")
            if rears_enabled is None:
                rears_enabled = enabled.get("rears")
        body = {"enabled": {"rears": rears_enabled, "subs": subs_enabled}}
        return cast(BR.Accessories, await self._request("/accessories", "PUT", body))

    async def get_battery_status(self) -> BR.Battery:
        """Retrieve battery status."""
        return cast(BR.Battery, await self._request("/system/battery", "GET"))

    async def get_audio_mode(self) -> BR.AudioMode:
        """Retrieve the audio mode."""
        return cast(BR.AudioMode, await self._request("/audio/mode", "GET"))

    async def set_audio_mode(self, mode: str) -> bool:
        """Set the audio mode."""
        result = await self._request("/audio/mode", "POST", {"value": mode})
        return result.get("value") == mode

    async def get_dual_mono_setting(self) -> BR.DualMonoSettings:
        """Retrieve the dual mono setting."""
        return cast(
            BR.DualMonoSettings, await self._request("/audio/dualMonoSelect", "GET")
        )

    async def set_dual_mono_setting(self, value: Union[int, str]) -> bool:
        """Set the dual mono setting."""
        result = await self._request("/audio/dualMonoSelect", "POST", {"value": value})
        return result.get("value") == value

    async def get_rebroadcast_latency_mode(self) -> BR.RebroadcastLatencyMode:
        """Retrieve the rebroadcast latency mode."""
        return cast(
            BR.RebroadcastLatencyMode,
            await self._request("/audio/rebroadcastLatency/mode", "GET"),
        )

    async def set_rebroadcast_latency_mode(self, mode: str) -> bool:
        """Set the rebroadcast latency mode."""
        result = await self._request(
            "/audio/rebroadcastLatency/mode", "PUT", {"mode": mode}
        )
        return result.get("mode") == mode

    async def get_active_groups(self) -> List[BR.ActiveGroup]:
        """Retrieve active groups."""
        groups = await self._request("/grouping/activeGroups", "GET")
        return [cast(BR.ActiveGroup, group) for group in groups.get("activeGroups", [])]

    async def set_active_group(self, other_product_ids: List[str]) -> Dict[str, Any]:
        """Set the active group including this device and other products."""
        body: Dict[str, List[Dict[str, Any]]] = {
            "products": [{"productId": self._device_id, "role": "NORMAL"}]
        }
        for product_id in other_product_ids:
            body["products"].append({"productId": product_id, "role": "NORMAL"})
        return await self._request("/grouping/activeGroups", "POST", body)

    async def add_to_active_group(
        self, active_group_id: str, other_product_ids: List[str]
    ) -> Dict[str, Any]:
        """Add products to the active group."""
        body = {
            "activeGroupId": active_group_id,
            "addProducts": [
                {"productId": pid, "role": "NORMAL"} for pid in other_product_ids
            ],
            "addGroups": [],
            "removeGroups": [],
            "removeProducts": [],
        }
        return await self._request("/grouping/activeGroups", "PUT", body)

    async def remove_from_active_group(
        self, active_group_id: str, other_product_ids: List[str]
    ) -> Dict[str, Any]:
        """Remove products from the active group."""
        body = {
            "name": "",
            "activeGroupId": active_group_id,
            "addProducts": [],
            "addGroups": [],
            "removeGroups": [],
            "removeProducts": [
                {"productId": pid, "role": "NORMAL"} for pid in other_product_ids
            ],
        }
        return await self._request("/grouping/activeGroups", "PUT", body)

    async def stop_active_groups(self) -> Dict[str, Any]:
        """Stop all active groups."""
        return await self._request("/grouping/activeGroups", "DELETE")

    async def get_system_timeout(self) -> BR.SystemTimeout:
        """Retrieve the system timeout settings."""
        return cast(
            BR.SystemTimeout, await self._request("/system/power/timeouts", "GET")
        )

    async def set_system_timeout(
        self, no_audio: bool, no_video: bool
    ) -> BR.SystemTimeout:
        """Set system timeout settings."""
        body = {"noAudio": no_audio, "noVideo": no_video}
        return cast(
            BR.SystemTimeout, await self._request("/system/power/timeouts", "PUT", body)
        )

    async def get_cec_settings(self) -> BR.CecSettings:
        """Retrieve the CEC settings."""
        return cast(BR.CecSettings, await self._request("/cec", "GET"))

    async def set_cec_settings(
        self, mode: Union[BR.CecMode, BR.CecSettingsSupportedValuesEnum]
    ) -> BR.CecSettings:
        """Set the CEC settings."""
        return cast(BR.CecSettings, await self._request("/cec", "PUT", {"mode": mode}))

    async def get_product_settings(self) -> BR.ProductSettings:
        """Retrieve the product settings."""
        return cast(
            BR.ProductSettings, await self._request("/system/productSettings", "GET")
        )

    async def get_network_status(self) -> BR.NetworkStatus:
        """Retrieve the network status."""
        return cast(BR.NetworkStatus, await self._request("/network/status", "GET"))

    async def get_wifi_status(self) -> BR.WifiStatus:
        """Retrieve the WiFi status."""
        return cast(BR.WifiStatus, await self._request("/network/wifi/status", "GET"))

    async def get_subwoofer_polarity(self) -> BR.SubwooferPolarity:
        """Retrieve the subwoofer polarity"""
        return cast(
            BR.SubwooferPolarity, await self._request("/audio/subwooferPolarity", "GET")
        )

    async def set_subwoofer_polarity(
        self, value: BR.SubwooferPolarityValue
    ) -> BR.SubwooferPolarity:
        """Set the subwoofer polarity (POLARITY_IN_PHASE or POLARITY_OUT_OF_PHASE)."""
        return cast(
            BR.SubwooferPolarity,
            await self._request("/audio/subwooferPolarity", "PUT", {"value": value}),
        )

    async def get_auto_volume(self) -> BR.AudioChoice:
        """Retrieve the auto volume setting."""
        return cast(BR.AudioChoice, await self._request("/audio/autoVolume", "GET"))

    async def set_auto_volume(self, value: str) -> BR.AudioChoice:
        """Set the auto volume setting (see properties.supportedValues)."""
        return cast(
            BR.AudioChoice,
            await self._request("/audio/autoVolume", "PUT", {"value": value}),
        )

    async def get_audio_content_type(self) -> BR.AudioChoice:
        """Retrieve the audio content type."""
        return cast(BR.AudioChoice, await self._request("/audio/contentType", "GET"))

    async def set_audio_content_type(self, value: str) -> BR.AudioChoice:
        """Set the audio content type."""
        return cast(
            BR.AudioChoice,
            await self._request("/audio/contentType", "PUT", {"value": value}),
        )

    async def get_eq_select(self) -> BR.EqSelect:
        """Retrieve the selected EQ."""
        return cast(BR.EqSelect, await self._request("/audio/eqSelect", "GET"))

    async def set_eq_select(self, mode: str) -> BR.EqSelect:
        """Select an EQ (see properties.supportedModes)."""
        return cast(
            BR.EqSelect, await self._request("/audio/eqSelect", "PUT", {"mode": mode})
        )

    async def get_audio_format(self) -> BR.AudioFormat:
        """Retrieve the format of the current input signal."""
        return cast(BR.AudioFormat, await self._request("/audio/format", "GET"))

    async def set_shuffle(self, shuffle: bool) -> Dict[str, Any]:
        """Turn shuffle on or off for the current content."""
        value: BR.ShuffleValue = "ON" if shuffle else "OFF"
        return await self._request(
            "/content/nowPlaying/shuffle", "POST", {"shuffle": value}
        )

    async def set_repeat(self, repeat: BR.RepeatValue) -> Dict[str, Any]:
        """Set the repeat mode for the current content."""
        return await self._request(
            "/content/nowPlaying/repeat", "POST", {"repeat": repeat}
        )

    async def get_optical_auto_wake(self) -> BR.EnabledSetting:
        """Retrieve whether the device wakes up on an optical input signal."""
        return cast(
            BR.EnabledSetting,
            await self._request("/system/power/mode/opticalAutoWake", "GET"),
        )

    async def set_optical_auto_wake(self, enabled: bool) -> BR.EnabledSetting:
        """Enable or disable waking up on an optical input signal."""
        return cast(
            BR.EnabledSetting,
            await self._request(
                "/system/power/mode/opticalAutoWake", "PUT", {"enabled": enabled}
            ),
        )

    async def get_tv_audio_priority(self) -> BR.EnabledSetting:
        """Retrieve the TV audio priority setting."""
        return cast(
            BR.EnabledSetting,
            await self._request("/system/power/mode/tvAudioPriority", "GET"),
        )

    async def set_tv_audio_priority(self, enabled: bool) -> BR.EnabledSetting:
        """Enable or disable TV audio priority."""
        return cast(
            BR.EnabledSetting,
            await self._request(
                "/system/power/mode/tvAudioPriority", "PUT", {"enabled": enabled}
            ),
        )

    async def get_power_macro(self) -> BR.PowerMacro:
        """Retrieve the power macro (switch the TV on together with the device)."""
        return cast(BR.PowerMacro, await self._request("/system/power/macro", "GET"))

    async def set_power_macro(self, enabled: bool, power_on_tv: bool) -> BR.PowerMacro:
        """Configure the power macro."""
        body = {"enabled": enabled, "powerOnTv": power_on_tv}
        return cast(
            BR.PowerMacro, await self._request("/system/power/macro", "PUT", body)
        )

    async def get_product_name(self) -> BR.ProductName:
        """Retrieve the user-visible device name."""
        return cast(BR.ProductName, await self._request("/system/productName", "GET"))

    async def set_product_name(self, name: str) -> BR.ProductName:
        """Rename the device."""
        return cast(
            BR.ProductName,
            await self._request("/system/productName", "PUT", {"name": name}),
        )

    async def get_system_state(self) -> BR.SystemState:
        """Retrieve the system state (e.g. IDLE, NETWORK_STANDBY)."""
        return cast(BR.SystemState, await self._request("/system/state", "GET"))

    async def get_operational_mode_state(self) -> BR.SystemState:
        """Retrieve the operational mode (e.g. ON_MAIN)."""
        return cast(BR.SystemState, await self._request("/operationalModeState", "GET"))

    async def get_update_status(self) -> BR.SystemUpdateStatus:
        """Retrieve the software update status."""
        return cast(
            BR.SystemUpdateStatus, await self._request("/system/update/status", "GET")
        )

    async def get_time_zone(self) -> BR.TimeZone:
        """Retrieve the configured time zone."""
        return cast(BR.TimeZone, await self._request("/system/timeZone", "GET"))

    async def get_language(self) -> BR.Language:
        """Retrieve the configured language."""
        return cast(BR.Language, await self._request("/system/language", "GET"))

    async def get_lightbar(self) -> BR.Lightbar:
        """Retrieve the light bar animation state."""
        return cast(BR.Lightbar, await self._request("/ui/lightbar", "GET"))

    async def get_cast_settings(self) -> BR.CastSettings:
        """Retrieve the Chromecast settings (isEnable tells whether casting is set up)."""
        return cast(BR.CastSettings, await self._request("/cast/settings", "GET"))

    async def get_voice_settings(self) -> BR.VoiceSettings:
        """Retrieve the voice assistant settings."""
        return cast(BR.VoiceSettings, await self._request("/voice/settings", "GET"))

    async def get_configured_devices(self) -> BR.ConfiguredDevices:
        """Retrieve the configured external devices (e.g. the TV on HDMI)."""
        return cast(
            BR.ConfiguredDevices,
            await self._request("/device/configuredDevices", "GET"),
        )

    async def get_wan_status(self) -> BR.WanStatus:
        """Retrieve whether the device reaches the internet."""
        return cast(BR.WanStatus, await self._request("/network/wanStatus", "GET"))

    async def get_wifi_profiles(self) -> BR.WifiProfiles:
        """Retrieve the saved WiFi networks."""
        return cast(
            BR.WifiProfiles, await self._request("/network/wifi/profile", "GET")
        )

    async def get_bluetooth_mac_address(self) -> BR.BluetoothMacAddress:
        """Retrieve the device's Bluetooth MAC address."""
        return cast(
            BR.BluetoothMacAddress, await self._request("/bluetooth/macAddr", "GET")
        )

    async def get_bluetooth_device_mode(self) -> BR.BluetoothDeviceMode:
        """Retrieve the Bluetooth mode."""
        return cast(
            BR.BluetoothDeviceMode, await self._request("/bluetooth/deviceMode", "GET")
        )

    async def get_bluetooth_source_list(self) -> BR.BluetoothSourceList:
        """Retrieve paired Bluetooth output devices."""
        return cast(
            BR.BluetoothSourceList, await self._request("/bluetooth/source/list", "GET")
        )

    def is_connected(self) -> bool:
        """Return True if the WebSocket is connected."""
        return self._connected

    async def set_chromecast(self, enable: bool = True) -> Dict[str, Any]:
        """Enable Chromecast on the device (PUT /cast/setup)."""
        cached = self._bose_auth.getCachedToken() if self._bose_auth else None
        if cached is None:
            raise BoseAuthMissingException()
        body: Dict[str, Any] = {"bosePersonID": cached.get("bose_person_id")}
        return await self._request(
            "/cast/setup" if enable else "/cast/teardown", "PUT", body
        )


class BoseFunctionNotSupportedException(Exception):
    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(self.message)


class BoseNotConnectedException(Exception):
    def __init__(self) -> None:
        self.message = "Not connected: call connect() first."
        super().__init__(self.message)


class BoseAuthMissingException(Exception):
    def __init__(self) -> None:
        self.message = "No access token available: pass a logged-in BoseAuth."
        super().__init__(self.message)


class BoseCapabilitiesNotLoadedException(Exception):
    def __init__(self) -> None:
        self.message = "Capabilities not loaded yet."
        super().__init__(self.message)


class BoseInvalidAudioSettingException(Exception):
    def __init__(self, setting: str) -> None:
        self.setting = setting
        self.message = f"Invalid audio setting: {setting}"
        super().__init__(self.message)


class BoseRequestException(Exception):
    def __init__(
        self,
        method: str,
        resource: str,
        body: Dict[str, Any],
        http_status: int,
        error_status: int,
        message: str,
    ) -> None:
        self.method = method
        self.resource = resource
        self.body = body
        self.http_status = http_status
        self.error_status = error_status
        self.message = message

        super().__init__(
            f"'{method} {resource}' returned {http_status}: Bose Error #{error_status} - {self.message}"
        )
        _LOGGER.debug(f"Request body for previous error: {json.dumps(body, indent=4)}")
