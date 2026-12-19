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
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, cast
from pybose.BoseAuth import BoseAuth

if TYPE_CHECKING:
    from websockets.asyncio.client import ClientConnection
    from websockets.typing import Subprotocol

from . import BoseResponse as BR
from .speaker.system import SystemMixin
from .speaker.audio import AudioMixin
from .speaker.content import ContentMixin
from .speaker.accessories import AccessoriesMixin
from .speaker.bluetooth import BluetoothMixin
from .speaker.grouping import GroupingMixin
from .speaker.network import NetworkMixin
from .speaker.devices import DevicesMixin
from .speaker.ui import UiMixin
from .speaker.constants import AUDIO_SETTINGS as AUDIO_SETTINGS
from .speaker.constants import DEFAULT_SUBSCRIBE_RESOURCES as DEFAULT_SUBSCRIBE_RESOURCES
from .speaker.exceptions import BoseFunctionNotSupportedException as BoseFunctionNotSupportedException
from .speaker.exceptions import BoseNotConnectedException as BoseNotConnectedException
from .speaker.exceptions import BoseAuthMissingException as BoseAuthMissingException
from .speaker.exceptions import BoseCapabilitiesNotLoadedException as BoseCapabilitiesNotLoadedException
from .speaker.exceptions import BoseInvalidAudioSettingException as BoseInvalidAudioSettingException
from .speaker.exceptions import BoseRequestException as BoseRequestException

_LOGGER = logging.getLogger(__name__)


# A speaker whose clock runs slightly behind rejects a freshly issued token
# with "JWT not before check failed" until its clock passes the token's nbf
# claim, so such requests are retried for a few seconds before giving up.
JWT_NOT_BEFORE_RETRIES = 3
JWT_NOT_BEFORE_RETRY_DELAY = 2

# A speaker simply stays quiet about requests it cannot answer (offline, in
# standby, or asked for a resource it does not implement), so every request
# stops waiting for its response after this many seconds instead of forever.
DEFAULT_REQUEST_TIMEOUT = 30


class BoseSpeaker(
    SystemMixin,
    AudioMixin,
    ContentMixin,
    AccessoriesMixin,
    BluetoothMixin,
    GroupingMixin,
    NetworkMixin,
    DevicesMixin,
    UiMixin,
):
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
        self._receiver_task: Optional[asyncio.Task[None]] = None
        self._receivers: Dict[int, Callable[[BR.BoseMessage], None]] = {}
        self._subscribed_resources: List[str] = []
        self._message_queue: asyncio.Queue[BR.BoseMessage] = asyncio.Queue()
        self._capabilities: Optional[BR.Capabilities] = None
        self._auto_reconnect = auto_reconnect
        self._bose_auth: Optional[BoseAuth] = bose_auth
        self._on_exception = on_exception
        self._connected = False
        self._connecting: Optional[asyncio.Future[None]] = None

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

    def is_connected(self) -> bool:
        """Return True if the WebSocket is connected."""
        return self._connected
