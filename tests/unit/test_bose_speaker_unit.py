import asyncio
import json
import logging
import websockets
import jwt
import time
import pytest
from ssl import CERT_NONE
from unittest.mock import patch

from pybose.BoseSpeaker import (
    BoseSpeaker,
    BoseAuth,
    BoseAuthMissingException,
    BoseInvalidAudioSettingException,
    BoseRequestException,
)

# Helper async function (optional)
async def async_return(result):
    return result

# Dummy async fake connect to avoid real network connection
async def fake_connect(url, subprotocols, ssl):
    class FakeWS:
        def __init__(self):
            self.closed = False
            self.close_code = None
        async def send(self, message):
            pass
        async def recv(self):
            await asyncio.sleep(0.05)
            return json.dumps({
                "header": {"msgtype": "RESPONSE", "reqID": 1, "status": 200},
                "body": {"dummy": "capabilities", "device": "new-device-id"}
            })
        async def close(self):
            self.closed = True
            self.close_code = 1000
    return FakeWS()

# --- Synchronous methods ---

def test_bose_speaker_init():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    assert bose.get_device_id() == "dummy_device"
    assert bose._host == "dummy_host"
    # Assuming _req_id starts at 1
    assert bose._req_id == 1
    # Check that the SSL context is created with verification disabled
    assert bose._ssl_context.verify_mode == CERT_NONE
    # Other internal variables
    assert bose._subprotocol == "eco2"
    assert isinstance(bose._responses, list)
    assert isinstance(bose._receivers, dict)

def test_attach_and_detach_receiver():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host")
    callback = lambda msg: None
    rec_id = bose.attach_receiver(callback)
    assert rec_id in bose._receivers
    bose.detach_receiver(rec_id)
    assert rec_id not in bose._receivers

@pytest.mark.asyncio
async def test_request_success():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    bose._req_id = 1
    # Patch has_capability to always return True
    bose.has_capability = lambda endpoint: True

    # Use the FakeWebsocket class (which defines a send method) for fake_connect.
    async def fake_connect():
        bose._websocket = FakeWebsocket()
    await fake_connect()

    dummy_response = {
        "header": {
            "msgtype": "RESPONSE",
            "reqID": 1,
            "status": 200,
        },
        "body": {"result": "success"},
    }
    bose._responses.append(dummy_response)
    result = await bose._request("/dummy/resource", "GET")
    assert result == {"result": "success"}


@pytest.mark.asyncio
async def test_request_error():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    bose._req_id = 1
    bose.has_capability = lambda endpoint: True

    async def fake_connect():
        bose._websocket = FakeWebsocket()
    bose.connect = fake_connect
    await bose.connect()
    await bose.connect()

    dummy_response = {
        "header": {
            "msgtype": "RESPONSE",
            "reqID": 1,
            "status": 400,
        },
        "error": {"code": 123, "message": "Error occurred"},
    }
    bose._responses.append(dummy_response)
    with pytest.raises(BoseRequestException) as excinfo:
        await bose._request("/dummy/resource", "GET")
    assert "400" in str(excinfo.value)


import importlib

bose_speaker_module = importlib.import_module("pybose.BoseSpeaker")


def _nbf_response(req_id):
    return {
        "header": {"msgtype": "RESPONSE", "reqID": req_id, "status": 401},
        "error": {"code": 0, "message": "JWT not before check failed"},
    }


def _make_bose():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    bose._req_id = 1
    bose.has_capability = lambda endpoint: True
    bose._websocket = FakeWebsocket()
    return bose


@pytest.mark.asyncio
async def test_request_retries_when_token_is_not_yet_valid(monkeypatch):
    monkeypatch.setattr(bose_speaker_module, "JWT_NOT_BEFORE_RETRY_DELAY", 0)
    bose = _make_bose()

    # The speaker's clock is behind the fresh token's nbf claim at first, then catches up.
    bose._responses.append(_nbf_response(1))
    bose._responses.append({
        "header": {"msgtype": "RESPONSE", "reqID": 2, "status": 200},
        "body": {"result": "success"},
    })

    result = await bose._request("/dummy/resource", "GET")
    assert result == {"result": "success"}


@pytest.mark.asyncio
async def test_request_gives_up_when_token_stays_not_yet_valid(monkeypatch):
    monkeypatch.setattr(bose_speaker_module, "JWT_NOT_BEFORE_RETRY_DELAY", 0)
    exceptions = []
    bose = _make_bose()
    bose._on_exception = exceptions.append

    for req_id in range(1, 6):
        bose._responses.append(_nbf_response(req_id))

    with pytest.raises(BoseRequestException) as excinfo:
        await bose._request("/dummy/resource", "GET")
    assert "not before" in str(excinfo.value)
    # Only the final failure reaches the exception callback.
    assert len(exceptions) == 1


@pytest.mark.asyncio
async def test_handled_not_before_retry_is_logged_at_debug(monkeypatch, caplog):
    monkeypatch.setattr(bose_speaker_module, "JWT_NOT_BEFORE_RETRY_DELAY", 0)
    bose = _make_bose()
    bose._responses.append(_nbf_response(1))
    bose._responses.append({
        "header": {"msgtype": "RESPONSE", "reqID": 2, "status": 200},
        "body": {"result": "success"},
    })

    with caplog.at_level(logging.DEBUG):
        await bose._request("/dummy/resource", "GET")

    retry_records = [r for r in caplog.records if "clock skew" in r.getMessage()]
    assert len(retry_records) == 1
    assert retry_records[0].name == "pybose.BoseSpeaker"
    assert retry_records[0].levelno == logging.DEBUG
    assert "'GET /dummy/resource'" in retry_records[0].getMessage()
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert not [r for r in caplog.records if r.name == "root"]


@pytest.mark.asyncio
async def test_exhausted_not_before_retries_still_raise(monkeypatch, caplog):
    monkeypatch.setattr(bose_speaker_module, "JWT_NOT_BEFORE_RETRY_DELAY", 0)
    bose = _make_bose()
    for req_id in range(1, 6):
        bose._responses.append(_nbf_response(req_id))

    with caplog.at_level(logging.DEBUG), pytest.raises(BoseRequestException):
        await bose._request("/dummy/resource", "GET")

    retry_records = [r for r in caplog.records if "clock skew" in r.getMessage()]
    assert len(retry_records) == bose_speaker_module.JWT_NOT_BEFORE_RETRIES
    assert all(r.levelno == logging.DEBUG for r in retry_records)


@pytest.mark.asyncio
async def test_request_does_not_retry_other_401_errors():
    bose = _make_bose()
    bose._responses.append({
        "header": {"msgtype": "RESPONSE", "reqID": 1, "status": 401},
        "error": {"code": 1, "message": "token expired"},
    })

    with pytest.raises(BoseRequestException) as excinfo:
        await bose._request("/dummy/resource", "GET")
    assert "token expired" in str(excinfo.value)
    
    
# --- Testing connection and disconnection ---
class FakeWebsocket:
    def __init__(self):
        self.closed = False
        self.close_code = None
    async def send(self, message):
        pass
    async def recv(self):
        await asyncio.sleep(0.05)
        return json.dumps({
            "header": {"msgtype": "RESPONSE", "reqID": 1, "status": 200},
            "body": {"dummy": "capabilities", "device": "new-device-id"}
        })
    async def close(self):
        self.closed = True
        self.close_code = 1000

@pytest.mark.asyncio
async def test_connect_and_disconnect():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    # Override connect to not actually call websockets.connect
    bose.connect = lambda: asyncio.sleep(0)
    bose._websocket = FakeWebsocket()
    bose.get_capabilities = lambda: asyncio.sleep(0)
    await bose.connect()
    assert bose._websocket is not None
    await bose.disconnect()
    assert bose._websocket.close_code == 1000

# --- Testing wrapper functions that delegate to _request ---
@pytest.mark.asyncio
async def test_get_capabilities():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_capabilities = {"group": []}
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return dummy_capabilities
    bose._request = fake_request
    caps = await bose.get_capabilities()
    assert caps == dummy_capabilities
    assert bose._capabilities == dummy_capabilities

@pytest.mark.asyncio
async def test_get_system_info():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_info = {"system": "info"}
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return dummy_info
    bose._request = fake_request
    result = await bose.get_system_info()
    assert result == dummy_info

@pytest.mark.asyncio
async def test_get_audio_volume():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_volume = {"volume": 50}
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return dummy_volume
    bose._request = fake_request
    result = await bose.get_audio_volume()
    assert result == dummy_volume

@pytest.mark.asyncio
async def test_set_audio_volume():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    volume = 75
    captured_body = None
    async def fake_request(resource, method, body=None, **kwargs):
        nonlocal captured_body
        if body is None:
            body = {}
        captured_body = body
        return {"volume": volume}
    bose._request = fake_request
    result = await bose.set_audio_volume(volume)
    assert result == {"volume": volume}
    assert captured_body == {"value": volume}

@pytest.mark.asyncio
async def test_get_now_playing():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_now_playing = {"nowPlaying": "song"}
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return dummy_now_playing
    bose._request = fake_request
    result = await bose.get_now_playing()
    assert result == dummy_now_playing

@pytest.mark.asyncio
async def test_get_power_state_and_set_power_state():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_power = {"power": "ON"}
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return dummy_power
    bose._request = fake_request
    state = await bose.get_power_state()
    assert state == dummy_power

    captured_body = None
    async def fake_set_request(resource, method, body=None, **kwargs):
        nonlocal captured_body
        if body is None:
            body = {}
        captured_body = body
        return {}
    bose._request = fake_set_request
    await bose.set_power_state(True)
    assert captured_body == {"power": "ON"}
    await bose.set_power_state(False)
    assert captured_body == {"power": "OFF"}

# --- Testing transport control functions (pause, play, skip, seek) ---
@pytest.mark.asyncio
async def test_control_transport_functions():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    async def fake_control_transport(control):
        return {"state": control}
    bose._control_transport = fake_control_transport

    result = await bose.pause()
    assert result["state"] == "PAUSE"

    result = await bose.play()
    assert result["state"] == "PLAY"

    result = await bose.skip_next()
    assert result["state"] == "SKIPNEXT"

    result = await bose.skip_previous()
    assert result["state"] == "SKIPPREVIOUS"

    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return body
    bose._request = fake_request
    position = 120
    result = await bose.seek(position)
    assert result == {"position": position, "state": "SEEK"}

# --- Testing request_playback_preset ---
@pytest.mark.asyncio
async def test_request_playback_preset():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_preset = {
        "actions": [
            {"payload": {"contentItem": {
                "source": "dummy_source",
                "sourceAccount": "dummy_account",
                "location": "dummy_location",
                "name": "dummy_name",
                "containerArt": "dummy_art",
                "presetable": True,
                "type": "dummy_type",
            }}}
        ]
    }
    async def fake_request(*args, **kwargs):
        return True
    bose._request = fake_request
    result = await bose.request_playback_preset(dummy_preset, "initiator123")
    assert result is True

# --- Testing subscribe and source functions ---
@pytest.mark.asyncio
async def test_subscribe():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_response = {"subscribed": True}
    captured_args = None
    async def fake_request(resource, method, body=None, version=None, **kwargs):
        nonlocal captured_args
        if body is None:
            body = {}
        captured_args = (resource, method, body, version)
        return dummy_response
    bose._request = fake_request
    result = await bose.subscribe(["/dummy/resource"])
    assert result == dummy_response
    assert bose._subscribed_resources == ["/dummy/resource"]

@pytest.mark.asyncio
async def test_switch_tv_source():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    async def fake_set_source(source, sourceAccount):
        return {"nowPlaying": "tv"}
    bose.set_source = fake_set_source
    result = await bose.switch_tv_source()
    assert result["nowPlaying"] == "tv"

@pytest.mark.asyncio
async def test_set_source():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return body
    bose._request = fake_request
    # Remove any override on set_source so that the actual method is used.
    if hasattr(bose, "set_source_original"):
        bose.set_source = bose.set_source_original
    else:
        # Force using _request implementation by deleting the attribute if it exists
        if "set_source" in bose.__dict__:
            del bose.__dict__["set_source"]
    result = await bose.set_source("PRODUCT", "TV")
    assert result == {"source": "PRODUCT", "sourceAccount": "TV"}

# --- Testing get_sources ---
@pytest.mark.asyncio
async def test_get_sources():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_sources = {"sources": ["source1", "source2"]}
    async def fake_request(*args, **kwargs):
        return dummy_sources
    bose._request = fake_request
    result = await bose.get_sources()
    assert result == dummy_sources

# --- Testing audio setting functions ---
@pytest.mark.asyncio
async def test_get_audio_setting_valid():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_audio = {"audio": "value"}
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return dummy_audio
    bose._request = fake_request
    result = await bose.get_audio_setting("bass")
    assert result == dummy_audio

@pytest.mark.asyncio
async def test_get_audio_setting_invalid():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    with pytest.raises(BoseInvalidAudioSettingException):
        await bose.get_audio_setting("invalid_option")

@pytest.mark.asyncio
async def test_set_audio_setting_valid():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    option = "treble"
    value = 10
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return body
    bose._request = fake_request
    result = await bose.set_audio_setting(option, value)
    assert result == {"value": int(value)}

# --- Testing accessories functions ---
@pytest.mark.asyncio
async def test_get_accessories():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_accessories = {"accessories": True}
    async def fake_request(*args, **kwargs):
        return dummy_accessories
    bose._request = fake_request
    result = await bose.get_accessories()
    assert result == dummy_accessories

@pytest.mark.asyncio
async def test_put_accessories():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    async def fake_get_accessories():
        return {"controllable": {"rears": True, "subs": True},
                "enabled": {"rears": False, "subs": True}, "pairing": False}
    bose.get_accessories = fake_get_accessories
    captured = []
    async def fake_request(resource, method, body=None, **kwargs):
        captured.append((resource, method, body))
        return {"enabled": body["enabled"]}
    bose._request = fake_request

    # no arguments: re-sends the current state
    result = await bose.put_accessories()
    assert captured[-1] == ("/accessories", "PUT", {"enabled": {"rears": False, "subs": True}})
    assert result == {"enabled": {"rears": False, "subs": True}}

    # one argument: the other keeps its current value
    await bose.put_accessories(rears_enabled=True)
    assert captured[-1][2] == {"enabled": {"rears": True, "subs": True}}
    await bose.put_accessories(subs_enabled=False)
    assert captured[-1][2] == {"enabled": {"rears": False, "subs": False}}

    # both arguments: no GET needed
    async def fail_get():
        raise AssertionError("get_accessories should not be called")
    bose.get_accessories = fail_get
    await bose.put_accessories(subs_enabled=False, rears_enabled=False)
    assert captured[-1][2] == {"enabled": {"rears": False, "subs": False}}

# --- Testing battery, audio mode, dual mono, and latency mode functions ---
@pytest.mark.asyncio
async def test_get_battery_status():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_battery = {"battery": 80}
    async def fake_request(*args, **kwargs):
        return dummy_battery
    bose._request = fake_request
    result = await bose.get_battery_status()
    assert result == dummy_battery

@pytest.mark.asyncio
async def test_get_audio_mode_and_set_audio_mode():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_mode = {"mode": "stereo"}
    async def fake_request(*args, **kwargs):
        return dummy_mode
    bose._request = fake_request
    result = await bose.get_audio_mode()
    assert result == dummy_mode

    mode = "mono"
    async def fake_request_set(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return {"value": mode}
    bose._request = fake_request_set
    result = await bose.set_audio_mode(mode)
    assert result is True
    async def fake_request_fail(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return {"value": "different"}
    bose._request = fake_request_fail
    result = await bose.set_audio_mode(mode)
    assert result is False

@pytest.mark.asyncio
async def test_get_dual_mono_and_set_dual_mono_setting():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_dm = {"dualMono": "setting"}
    async def fake_request(*args, **kwargs):
        return dummy_dm
    bose._request = fake_request
    result = await bose.get_dual_mono_setting()
    assert result == dummy_dm

    value = "value1"
    async def fake_request_set(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return {"value": value}
    bose._request = fake_request_set
    result = await bose.set_dual_mono_setting(value)
    assert result is True
    async def fake_request_fail(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return {"value": "different"}
    bose._request = fake_request_fail
    result = await bose.set_dual_mono_setting(value)
    assert result is False

@pytest.mark.asyncio
async def test_get_rebroadcast_latency_mode_and_set_rebroadcast_latency_mode():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_mode = {"mode": "auto"}
    async def fake_request(*args, **kwargs):
        return dummy_mode
    bose._request = fake_request
    result = await bose.get_rebroadcast_latency_mode()
    assert result == dummy_mode

    # the device answers with {"mode": ..., "properties": ...}
    mode = "SYNC_TO_ZONE"
    async def fake_request_set(resource, method, body=None, **kwargs):
        return {"mode": body["mode"], "properties": {"supportedModes": ["SYNC_TO_ROOM", "SYNC_TO_ZONE"]}}
    bose._request = fake_request_set
    result = await bose.set_rebroadcast_latency_mode(mode)
    assert result is True
    async def fake_request_fail(resource, method, body=None, **kwargs):
        return {"mode": "SYNC_TO_ROOM"}
    bose._request = fake_request_fail
    result = await bose.set_rebroadcast_latency_mode(mode)
    assert result is False

# --- Testing active groups functions ---
@pytest.mark.asyncio
async def test_get_active_groups():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    dummy_groups = {"activeGroups": [{"group": "group1"}, {"group": "group2"}]}
    async def fake_request(*args, **kwargs):
        return dummy_groups
    bose._request = fake_request
    result = await bose.get_active_groups()
    assert len(result) == 2

@pytest.mark.asyncio
async def test_set_active_group():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    captured_body = None
    async def fake_request(resource, method, body=None, **kwargs):
        nonlocal captured_body
        if body is None:
            body = {}
        captured_body = body
        return True
    bose._request = fake_request
    result = await bose.set_active_group(["device2", "device3"])
    assert result is True
    assert captured_body["products"][0]["productId"] == "device1"
    assert captured_body["products"][1]["productId"] == "device2"
    assert captured_body["products"][2]["productId"] == "device3"

@pytest.mark.asyncio
async def test_add_and_remove_from_active_group():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    captured_body = None
    async def fake_request(resource, method, body=None, **kwargs):
        nonlocal captured_body
        if body is None:
            body = {}
        captured_body = body
        return True
    bose._request = fake_request
    result = await bose.add_to_active_group("group1", ["device2", "device3"])
    assert result is True
    assert captured_body["activeGroupId"] == "group1"
    assert len(captured_body["addProducts"]) == 2

    captured_body = None
    result = await bose.remove_from_active_group("group1", ["device2"])
    assert result is True
    assert captured_body["activeGroupId"] == "group1"
    assert len(captured_body["removeProducts"]) == 1

@pytest.mark.asyncio
async def test_stop_active_groups():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    async def fake_request(*args, **kwargs):
        return True
    bose._request = fake_request
    result = await bose.stop_active_groups()
    assert result is True

# --- Testing system timeout functions ---
@pytest.mark.asyncio
async def test_get_and_set_system_timeout():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    dummy_timeout = {"timeout": 30}
    async def fake_request(*args, **kwargs):
        return dummy_timeout
    bose._request = fake_request
    result = await bose.get_system_timeout()
    assert result == dummy_timeout

    captured_body = None
    async def fake_request_set(resource, method, body=None, **kwargs):
        nonlocal captured_body
        if body is None:
            body = {}
        captured_body = body
        return dummy_timeout
    bose._request = fake_request_set
    result = await bose.set_system_timeout(True, False)
    assert result == dummy_timeout
    assert captured_body == {"noAudio": True, "noVideo": False}

# --- Testing CEC and product settings functions ---
@pytest.mark.asyncio
async def test_get_and_set_cec_settings():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    dummy_cec = {"cec": "settings"}
    async def fake_request(*args, **kwargs):
        return dummy_cec
    bose._request = fake_request
    result = await bose.get_cec_settings()
    assert result == dummy_cec

    mode = "mode1"
    async def fake_request_set(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return {"mode": mode}
    bose._request = fake_request_set
    result = await bose.set_cec_settings(mode)
    assert result["mode"] == mode

@pytest.mark.asyncio
async def test_get_product_settings():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    dummy_settings = {"setting": "value"}
    async def fake_request(*args, **kwargs):
        return dummy_settings
    bose._request = fake_request
    result = await bose.get_product_settings()
    assert result == dummy_settings


# --- Testing Bluetooth functions ---
@pytest.mark.asyncio
async def test_get_bluetooth_source_status():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    dummy_source_status = {
        "devices": []
    }
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        assert resource == "/bluetooth/source/status"
        assert method == "GET"
        return dummy_source_status
    bose._request = fake_request  # type: ignore
    result = await bose.get_bluetooth_source_status()
    assert result == dummy_source_status


@pytest.mark.asyncio
async def test_get_bluetooth_sink_status():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    dummy_sink_status = {
        "activeDevice": "3c:5e:b2:f5:c1:25",
        "devices": [
            {
                "deviceClass": "7A020C",
                "mac": "3c:5e:b2:f5:c1:25",
                "name": "Test Phone"
            }
        ],
        "status": "APP_CONNECTED"
    }
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        assert resource == "/bluetooth/sink/status"
        assert method == "GET"
        return dummy_sink_status
    bose._request = fake_request  # type: ignore
    result = await bose.get_bluetooth_sink_status()
    assert result == dummy_sink_status
    assert result.get("activeDevice") == "3c:5e:b2:f5:c1:25"  # type: ignore
    assert len(result.get("devices", [])) == 1  # type: ignore
    assert result.get("devices", [])[0]["name"] == "Test Phone"  # type: ignore


@pytest.mark.asyncio
async def test_get_bluetooth_sink_status_pairable():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    dummy_sink_status = {
        "devices": [],
        "status": "APP_PAIRABLE"
    }
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        return dummy_sink_status
    bose._request = fake_request  # type: ignore
    result = await bose.get_bluetooth_sink_status()
    assert result.get("status") == "APP_PAIRABLE"  # type: ignore
    assert len(result.get("devices", [])) == 0  # type: ignore


@pytest.mark.asyncio
async def test_get_bluetooth_sink_list():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    dummy_sink_list = {
        "devices": [
            {
                "deviceClass": "38010C",
                "mac": "df:12:af:0c:6b:ba",
                "name": "Test MacBook Pro"
            },
            {
                "deviceClass": "7A020C",
                "mac": "3c:5e:b2:f5:c1:25", 
                "name": "Test Phone"
            }
        ]
    }
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        assert resource == "/bluetooth/sink/list"
        assert method == "GET"
        return dummy_sink_list
    bose._request = fake_request  # type: ignore
    result = await bose.get_bluetooth_sink_list()
    assert result == dummy_sink_list
    assert len(result.get("devices", [])) == 2  # type: ignore
    assert result.get("devices", [])[0]["name"] == "Test MacBook Pro"  # type: ignore
    assert result.get("devices", [])[1]["name"] == "Test Phone"  # type: ignore


@pytest.mark.asyncio
async def test_set_bluetooth_sink_pairable():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    captured_args = None
    async def fake_request(resource, method, body=None, **kwargs):
        nonlocal captured_args
        if body is None:
            body = {}
        captured_args = (resource, method, body)
        return {}
    bose._request = fake_request  # type: ignore
    await bose.set_bluetooth_sink_pairable()
    assert captured_args is not None
    assert captured_args[0] == "/bluetooth/sink/pairable"
    assert captured_args[1] == "POST"
    assert captured_args[2] == {}


@pytest.mark.asyncio
async def test_connect_bluetooth_sink_device():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    mac_address = "3c:5e:b2:f5:c1:25"
    captured_args = None
    async def fake_request(resource, method, body=None, **kwargs):
        nonlocal captured_args
        if body is None:
            body = {}
        captured_args = (resource, method, body)
        return {}
    bose._request = fake_request  # type: ignore
    await bose.connect_bluetooth_sink_device(mac_address)
    assert captured_args is not None
    assert captured_args[0] == "/bluetooth/sink/connect"
    assert captured_args[1] == "POST"
    assert captured_args[2] == {"mac": mac_address}


@pytest.mark.asyncio
async def test_disconnect_bluetooth_sink_device():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    mac_address = "3c:5e:b2:f5:c1:25"
    captured_args = None
    async def fake_request(resource, method, body=None, **kwargs):
        nonlocal captured_args
        if body is None:
            body = {}
        captured_args = (resource, method, body)
        return {}
    bose._request = fake_request  # type: ignore
    await bose.disconnect_bluetooth_sink_device(mac_address)
    assert captured_args is not None
    assert captured_args[0] == "/bluetooth/sink/disconnect"
    assert captured_args[1] == "POST"
    assert captured_args[2] == {"mac": mac_address}


@pytest.mark.asyncio
async def test_remove_bluetooth_sink_device():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    mac_address = "3c:5e:b2:f5:c1:25"
    captured_args = None
    async def fake_request(resource, method, body=None, **kwargs):
        nonlocal captured_args
        if body is None:
            body = {}
        captured_args = (resource, method, body)
        return {}
    bose._request = fake_request  # type: ignore
    await bose.remove_bluetooth_sink_device(mac_address)
    assert captured_args is not None
    assert captured_args[0] == "/bluetooth/sink/remove"
    assert captured_args[1] == "POST"
    assert captured_args[2] == {"mac": mac_address}


@pytest.mark.asyncio
async def test_bluetooth_connection_workflow():
    """Test a complete Bluetooth connection workflow based on bluetooth.json"""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    
    request_calls = []
    
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        request_calls.append((resource, method, body))
        
        # Simulate different responses based on the request
        if resource == "/bluetooth/sink/list" and method == "GET":
            if len(request_calls) == 1:  # First call - empty list
                return {"devices": []}
            else:  # After pairing - device appears
                return {
                    "devices": [
                        {
                            "deviceClass": "38010C",
                            "mac": "df:12:af:0c:6b:ba",
                            "name": "Test MacBook Pro"
                        }
                    ]
                }
        elif resource == "/bluetooth/sink/status" and method == "GET":
            if len(request_calls) <= 2:  # Before connection
                return {"devices": [], "status": "APP_PAIRABLE"}
            else:  # After connection
                return {
                    "activeDevice": "df:12:af:0c:6b:ba",
                    "devices": [
                        {
                            "deviceClass": "38010C",
                            "mac": "df:12:af:0c:6b:ba",
                            "name": "Test MacBook Pro"
                        }
                    ],
                    "status": "APP_CONNECTED"
                }
        elif resource == "/bluetooth/sink/pairable" and method == "POST":
            return {}
        elif resource == "/bluetooth/sink/connect" and method == "POST":
            return {}
        else:
            return {}
    
    bose._request = fake_request  # type: ignore
    
    # Step 1: Get initial device list (should be empty)
    device_list = await bose.get_bluetooth_sink_list()
    assert len(device_list.get("devices", [])) == 0  # type: ignore
    
    # Step 2: Check initial status (should be pairable)
    status = await bose.get_bluetooth_sink_status()
    assert status.get("status") == "APP_PAIRABLE"  # type: ignore
    
    # Step 3: Make device pairable
    await bose.set_bluetooth_sink_pairable()
    
    # Step 4: After pairing, device appears in list
    device_list = await bose.get_bluetooth_sink_list()
    assert len(device_list.get("devices", [])) == 1  # type: ignore
    assert device_list.get("devices", [])[0]["name"] == "Test MacBook Pro"  # type: ignore
    
    # Step 5: Connect to the device
    mac_address = device_list.get("devices", [])[0]["mac"]  # type: ignore
    await bose.connect_bluetooth_sink_device(mac_address)
    
    # Step 6: Check final status (should be connected)
    final_status = await bose.get_bluetooth_sink_status()
    assert final_status.get("status") == "APP_CONNECTED"  # type: ignore
    assert final_status.get("activeDevice") == mac_address  # type: ignore
    
    # Verify the correct sequence of API calls
    assert len(request_calls) == 6
    assert request_calls[0] == ("/bluetooth/sink/list", "GET", {})
    assert request_calls[1] == ("/bluetooth/sink/status", "GET", {})
    assert request_calls[2] == ("/bluetooth/sink/pairable", "POST", {})
    assert request_calls[3] == ("/bluetooth/sink/list", "GET", {})
    assert request_calls[4] == ("/bluetooth/sink/connect", "POST", {"mac": mac_address})
    assert request_calls[5] == ("/bluetooth/sink/status", "GET", {})


@pytest.mark.asyncio
async def test_bluetooth_disconnection_workflow():
    """Test Bluetooth disconnection workflow based on bluetooth.json"""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    
    request_calls = []
    
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        request_calls.append((resource, method, body))
        
        # Simulate different responses based on the request sequence
        if resource == "/bluetooth/sink/status" and method == "GET":
            if len(request_calls) == 1:  # Initially connected
                return {
                    "activeDevice": "3c:5e:b2:f5:c1:25",
                    "devices": [
                        {
                            "deviceClass": "7A020C",
                            "mac": "3c:5e:b2:f5:c1:25",
                            "name": "Test Phone"
                        }
                    ],
                    "status": "APP_CONNECTED"
                }
            else:  # After disconnection
                return {
                    "devices": [],
                    "status": "APP_PAIRABLE"
                }
        elif resource == "/bluetooth/sink/disconnect" and method == "POST":
            return {}
        else:
            return {}
    
    bose._request = fake_request  # type: ignore
    
    # Step 1: Check initial status (should be connected)
    status = await bose.get_bluetooth_sink_status()
    assert status.get("status") == "APP_CONNECTED"  # type: ignore
    assert status.get("activeDevice") == "3c:5e:b2:f5:c1:25"  # type: ignore
    
    # Step 2: Disconnect the device
    mac_address = status.get("activeDevice")  # type: ignore
    assert mac_address is not None
    await bose.disconnect_bluetooth_sink_device(mac_address)
    
    # Step 3: Check final status (should be pairable)
    final_status = await bose.get_bluetooth_sink_status()
    assert final_status.get("status") == "APP_PAIRABLE"  # type: ignore
    assert len(final_status.get("devices", [])) == 0  # type: ignore
    
    # Verify the correct sequence of API calls
    assert len(request_calls) == 3
    assert request_calls[0] == ("/bluetooth/sink/status", "GET", {})
    assert request_calls[1] == ("/bluetooth/sink/disconnect", "POST", {"mac": mac_address})
    assert request_calls[2] == ("/bluetooth/sink/status", "GET", {})


@pytest.mark.asyncio
async def test_bluetooth_device_management():
    """Test Bluetooth device management operations (remove/unpair)"""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    
    request_calls = []
    
    async def fake_request(resource, method, body=None, **kwargs):
        if body is None:
            body = {}
        request_calls.append((resource, method, body))
        
        if resource == "/bluetooth/sink/list" and method == "GET":
            if len(request_calls) == 1:  # Initially has devices
                return {
                    "devices": [
                        {
                            "deviceClass": "38010C",
                            "mac": "df:12:af:0c:6b:ba",
                            "name": "Test MacBook Pro"
                        },
                        {
                            "deviceClass": "7A020C",
                            "mac": "3c:5e:b2:f5:c1:25",
                            "name": "Test Phone"
                        }
                    ]
                }
            else:  # After removal
                return {
                    "devices": [
                        {
                            "deviceClass": "38010C",
                            "mac": "df:12:af:0c:6b:ba",
                            "name": "Test MacBook Pro"
                        }
                    ]
                }
        elif resource == "/bluetooth/sink/remove" and method == "POST":
            return {}
        else:
            return {}
    
    bose._request = fake_request  # type: ignore
    
    # Step 1: Get device list
    device_list = await bose.get_bluetooth_sink_list()
    assert len(device_list.get("devices", [])) == 2  # type: ignore
    
    # Step 2: Remove one device
    device_to_remove = device_list.get("devices", [])[1]["mac"]  # type: ignore
    await bose.remove_bluetooth_sink_device(device_to_remove)
    
    # Step 3: Verify device was removed
    updated_list = await bose.get_bluetooth_sink_list()
    assert len(updated_list.get("devices", [])) == 1  # type: ignore
    
    # Verify the correct sequence of API calls
    assert len(request_calls) == 3
    assert request_calls[0] == ("/bluetooth/sink/list", "GET", {})
    assert request_calls[1] == ("/bluetooth/sink/remove", "POST", {"mac": device_to_remove})
    assert request_calls[2] == ("/bluetooth/sink/list", "GET", {})

@pytest.mark.asyncio
async def test_connect_and_disconnect_success():
    """Test websocket connect and disconnect with actual websocket"""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="localhost", device_id="test_device")
    
    with patch('websockets.connect', new=fake_connect):
        await bose.connect()
        assert bose._websocket is not None
        assert bose.is_connected() is True
        
        await bose.disconnect()
        assert bose._websocket is None or bose._websocket.closed is True

@pytest.mark.asyncio
async def test_has_capability_true():
    """Test has_capability when endpoint exists"""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="localhost")
    
    # Set capabilities in the correct structure (note: has_capability looks for "group" key, not "groups")
    bose._capabilities = {
        "group": [
            {
                "endpoints": [
                    {"endpoint": "/volume"},
                    {"endpoint": "/power"}
                ]
            }
        ]
    }
    
    assert bose.has_capability("/volume") is True
    assert bose.has_capability("/power") is True

@pytest.mark.asyncio
async def test_has_capability_false():
    """Test has_capability when endpoint doesn't exist"""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="localhost")
    
    bose._capabilities = {
        "groups": [
            {
                "endpoints": [
                    {"endpointId": "/volume"}
                ]
            }
        ]
    }
    
    assert bose.has_capability("/nonexistent") is False

@pytest.mark.asyncio
async def test_has_capability_no_capabilities():
    """Test has_capability when capabilities not loaded"""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="localhost")
    
    # Expect exception when capabilities not loaded
    from pybose.BoseSpeaker import BoseCapabilitiesNotLoadedException
    with pytest.raises(BoseCapabilitiesNotLoadedException):
        bose.has_capability("/volume")

@pytest.mark.asyncio
async def test_set_audio_volume_muted():
    """Test muting audio"""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="localhost")
    
    async def fake_request(url, method, body=None):
        return {"actual": 0, "muted": True}
    
    bose._request = fake_request  # type: ignore
    result = await bose.set_audio_volume_muted(True)
    assert result["muted"] is True

@pytest.mark.asyncio
async def test_control_transport():
    """Test transport control private method"""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="localhost")
    
    async def fake_request(url, method, body=None):
        return {"status": "ok"}
    
    bose._request = fake_request  # type: ignore
    result = await bose._control_transport("PLAY")
    assert result["status"] == "ok"

@pytest.mark.asyncio
async def test_get_network_status():
    """Test getting network status"""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="localhost")
    
    async def fake_request(url, method, body=None):
        return {"interfaces": [{"type": "WIFI", "state": "CONNECTED"}]}
    
    bose._request = fake_request  # type: ignore
    result = await bose.get_network_status()
    assert result["interfaces"][0]["type"] == "WIFI"

@pytest.mark.asyncio
async def test_set_audio_setting_invalid():
    """Test setting invalid audio setting"""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="localhost")
    
    bose._audio_settings = {
        "bassCapabilities": {"available": ["0", "50", "100"]}
    }
    
    with pytest.raises(BoseInvalidAudioSettingException):
        await bose.set_audio_setting("bassCapabilities", "invalid_value")

@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("enable", "resource"), [(True, "/cast/setup"), (False, "/cast/teardown")]
)
@pytest.mark.parametrize("expires_in", [3600, -3600], ids=["valid", "expired"])
async def test_set_chromecast_sends_the_person_id(enable, resource, expires_in):
    """The Bose person ID is sent without checking or refreshing the token."""
    auth = BoseAuth()
    token = jwt.encode({"exp": int(time.time()) + expires_in}, "key", algorithm="HS256")
    auth.set_access_token(token, "dummy_refresh_token", "person123")
    bose = BoseSpeaker(bose_auth=auth, host="localhost")
    requests = []

    async def fake_request(url, method, body=None):
        requests.append((url, method, body))
        return {"resetCastAccount": False}

    bose._request = fake_request  # type: ignore
    with patch.object(auth, "do_token_refresh") as refresh:
        assert await bose.set_chromecast(enable) == {"resetCastAccount": False}
    assert requests == [(resource, "PUT", {"bosePersonID": "person123"})]
    refresh.assert_not_called()


@pytest.mark.asyncio
async def test_set_chromecast_without_token_raises():
    """Without a stored token there is no person ID to send."""
    bose = BoseSpeaker(bose_auth=BoseAuth(), host="localhost")

    with pytest.raises(BoseAuthMissingException):
        await bose.set_chromecast(True)


class BlockingWebsocket:
    """Websocket whose recv() only returns once the connection is closed."""

    def __init__(self):
        self._closed = asyncio.Event()

    async def send(self, message):
        pass

    async def recv(self):
        await self._closed.wait()
        raise websockets.ConnectionClosedOK(None, None)

    async def close(self):
        self._closed.set()


@pytest.mark.asyncio
async def test_disconnect_while_speaker_is_silent(monkeypatch, caplog):
    bose = _make_bose()
    reconnects = []

    async def fake_reconnect():
        reconnects.append(True)

    bose._websocket = BlockingWebsocket()
    bose._stop_event.clear()
    bose._receiver_task = asyncio.create_task(bose._receiver_loop())
    await asyncio.sleep(0)
    monkeypatch.setattr(bose, "connect", fake_reconnect)

    with caplog.at_level(logging.DEBUG):
        await asyncio.wait_for(bose.disconnect(), timeout=2)
        await asyncio.sleep(0.05)

    assert bose._receiver_task.done()
    assert reconnects == []
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


@pytest.mark.asyncio
async def test_lost_connection_still_reconnects(monkeypatch):
    bose = _make_bose()
    reconnects = []

    async def fake_reconnect():
        reconnects.append(True)

    websocket = BlockingWebsocket()
    bose._websocket = websocket
    bose._stop_event.clear()
    monkeypatch.setattr(bose, "connect", fake_reconnect)
    bose._receiver_task = asyncio.create_task(bose._receiver_loop())
    await asyncio.sleep(0)

    # The speaker drops the connection without disconnect() being called.
    await websocket.close()
    await asyncio.wait_for(bose._receiver_task, timeout=2)
    await asyncio.sleep(0.05)

    assert reconnects == [True]


@pytest.mark.asyncio
async def test_request_times_out_when_the_speaker_never_answers():
    bose = _make_bose()

    with pytest.raises(BoseRequestException) as excinfo:
        await bose._request("/dummy/resource", "GET", timeout=0.2)
    assert excinfo.value.http_status == 408
    assert "no response" in str(excinfo.value)


@pytest.mark.asyncio
async def test_request_within_the_timeout_still_succeeds():
    bose = _make_bose()
    bose._responses.append({
        "header": {"msgtype": "RESPONSE", "reqID": 1, "status": 200},
        "body": {"result": "success"},
    })

    result = await bose._request("/dummy/resource", "GET", timeout=0.2)
    assert result == {"result": "success"}


@pytest.mark.asyncio
async def test_request_timeout_can_be_set_on_the_speaker():
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device", request_timeout=0.2)
    bose.has_capability = lambda endpoint: True
    bose._websocket = FakeWebsocket()

    with pytest.raises(BoseRequestException) as excinfo:
        await bose._request("/dummy/resource", "GET")
    assert excinfo.value.http_status == 408


@pytest.mark.asyncio
async def test_not_before_retry_keeps_the_request_timeout(monkeypatch):
    monkeypatch.setattr(bose_speaker_module, "JWT_NOT_BEFORE_RETRY_DELAY", 0)
    bose = _make_bose()
    # The speaker rejects the token once and then never answers the retry.
    bose._responses.append(_nbf_response(1))

    with pytest.raises(BoseRequestException) as excinfo:
        await asyncio.wait_for(
            bose._request("/dummy/resource", "GET", timeout=0.2), timeout=5
        )
    assert excinfo.value.http_status == 408
    assert "within 0.2 seconds" in str(excinfo.value)


class OpenedWebsocket:
    """A websocket that is open until closed and never sends anything."""

    def __init__(self):
        self.closed = False
        self._closed = asyncio.Event()

    async def recv(self):
        await self._closed.wait()
        raise websockets.ConnectionClosedOK(None, None)

    async def send(self, message):
        pass

    async def close(self):
        self.closed = True
        self._closed.set()


@pytest.mark.asyncio
async def test_failed_connect_closes_the_websocket(monkeypatch):
    """A connect that fails after the socket opened must not leave it behind."""
    bose = _make_bose()
    websocket = OpenedWebsocket()

    async def fake_connect(*args, **kwargs):
        return websocket

    async def rejected():
        raise BoseRequestException("GET", "/system/capabilities", {}, 401, 0, "Unauthorized")

    monkeypatch.setattr(websockets, "connect", fake_connect)
    monkeypatch.setattr(bose, "get_capabilities", rejected)

    with pytest.raises(BoseRequestException):
        await asyncio.wait_for(bose.connect(), timeout=2)

    assert websocket.closed
    assert bose._receiver_task.done()
    assert not bose.is_connected()


class ScriptedWebsocket:
    """Delivers the given messages, then stays open without sending more."""

    def __init__(self, messages):
        self._messages = [json.dumps(m) for m in messages]
        self._closed = asyncio.Event()

    async def recv(self):
        if self._messages:
            return self._messages.pop(0)
        await self._closed.wait()
        raise websockets.ConnectionClosedOK(None, None)

    async def close(self):
        self._closed.set()


@pytest.mark.asyncio
async def test_failing_receiver_does_not_stop_the_receiver_loop(caplog):
    """One receiver raising must not end the loop for every other receiver."""
    bose = _make_bose()
    notification = {"header": {"msgtype": "NOTIFY", "resource": "/audio/volume"}, "body": {}}
    received = []

    def broken(message):
        raise AttributeError("Attribute hass is None for <entity unknown.unknown=unknown>")

    def detaches_itself(message):
        received.append(message["header"]["resource"])
        bose.detach_receiver(self_id)

    bose.attach_receiver(broken)
    self_id = bose.attach_receiver(detaches_itself)
    bose.attach_receiver(lambda message: received.append("last"))

    bose._websocket = ScriptedWebsocket([notification, notification])
    bose._stop_event.clear()
    bose._receiver_task = asyncio.create_task(bose._receiver_loop())
    with caplog.at_level(logging.ERROR):
        await asyncio.sleep(0.05)

    assert not bose._receiver_task.done()
    assert received == ["/audio/volume", "last", "last"]
    assert "Error in a message receiver" in caplog.text

    await asyncio.wait_for(bose.disconnect(), timeout=2)


class SpeakerSocket:
    """Answers every request like a speaker and refuses concurrent recv(), like websockets."""

    concurrent_recv = 0

    def __init__(self, dead=False):
        self.dead = dead
        self.closed = False
        self._inbox = asyncio.Queue()
        self._receiving = False

    async def send(self, raw):
        if self.dead or self.closed:
            raise websockets.ConnectionClosed(None, None)
        header = json.loads(raw)["header"]
        await self._inbox.put(
            json.dumps(
                {
                    "header": {
                        "msgtype": "RESPONSE",
                        "reqID": header["reqID"],
                        "status": 200,
                        "resource": header["resource"],
                        "device": "dummy_device",
                    },
                    "body": {},
                }
            )
        )

    async def recv(self):
        if self._receiving:
            SpeakerSocket.concurrent_recv += 1
            raise RuntimeError("cannot call recv while another coroutine is already running recv")
        self._receiving = True
        try:
            message = await self._inbox.get()
        finally:
            self._receiving = False
        if message is None:
            raise websockets.ConnectionClosedOK(None, None)
        return message

    async def close(self):
        if not self.closed:
            self.closed = True
            await self._inbox.put(None)


@pytest.mark.asyncio
async def test_concurrent_reconnects_share_one_connection(monkeypatch):
    """The receiver loop and a request reconnecting at once must not leave two receivers."""
    SpeakerSocket.concurrent_recv = 0
    opened = []

    async def slow_handshake(*args, **kwargs):
        await asyncio.sleep(0.05)
        opened.append(SpeakerSocket())
        return opened[-1]

    monkeypatch.setattr(websockets, "connect", slow_handshake)
    bose = _make_bose()
    bose._request_timeout = 2

    await asyncio.wait_for(asyncio.gather(bose.connect(), bose.connect()), timeout=5)
    await asyncio.sleep(0.1)

    assert len(opened) == 1
    assert SpeakerSocket.concurrent_recv == 0
    assert bose.is_connected()
    await bose.disconnect()


@pytest.mark.asyncio
async def test_connection_lost_while_connecting_reconnects(monkeypatch):
    """A request inside connect() that loses the connection reconnects instead of hanging."""
    sockets = iter([SpeakerSocket(dead=True), SpeakerSocket()])

    async def handshake(*args, **kwargs):
        return next(sockets)

    monkeypatch.setattr(websockets, "connect", handshake)
    bose = _make_bose()
    bose._request_timeout = 2

    await asyncio.wait_for(bose.connect(), timeout=5)

    assert bose.is_connected()
    await bose.disconnect()

def _speaker_recording_requests(response=None):
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    calls = []
    async def fake_request(resource, method, body=None, **kwargs):
        calls.append((resource, method, body))
        return response if response is not None else {"ok": True}
    bose._request = fake_request
    return bose, calls


@pytest.mark.asyncio
@pytest.mark.parametrize("call,expected", [
    (lambda b: b.get_subwoofer_polarity(), ("/audio/subwooferPolarity", "GET", None)),
    (lambda b: b.set_subwoofer_polarity("POLARITY_OUT_OF_PHASE"), ("/audio/subwooferPolarity", "PUT", {"value": "POLARITY_OUT_OF_PHASE"})),
    (lambda b: b.get_auto_volume(), ("/audio/autoVolume", "GET", None)),
    (lambda b: b.set_auto_volume("AUTO"), ("/audio/autoVolume", "PUT", {"value": "AUTO"})),
    (lambda b: b.get_audio_content_type(), ("/audio/contentType", "GET", None)),
    (lambda b: b.set_audio_content_type("VIDEO"), ("/audio/contentType", "PUT", {"value": "VIDEO"})),
    (lambda b: b.get_eq_select(), ("/audio/eqSelect", "GET", None)),
    (lambda b: b.set_eq_select("EQ_OFF"), ("/audio/eqSelect", "PUT", {"mode": "EQ_OFF"})),
    (lambda b: b.get_audio_format(), ("/audio/format", "GET", None)),
    (lambda b: b.set_shuffle(True), ("/content/nowPlaying/shuffle", "POST", {"shuffle": "ON"})),
    (lambda b: b.set_shuffle(False), ("/content/nowPlaying/shuffle", "POST", {"shuffle": "OFF"})),
    (lambda b: b.set_repeat("ALL"), ("/content/nowPlaying/repeat", "POST", {"repeat": "ALL"})),
    (lambda b: b.get_optical_auto_wake(), ("/system/power/mode/opticalAutoWake", "GET", None)),
    (lambda b: b.set_optical_auto_wake(False), ("/system/power/mode/opticalAutoWake", "PUT", {"enabled": False})),
    (lambda b: b.get_tv_audio_priority(), ("/system/power/mode/tvAudioPriority", "GET", None)),
    (lambda b: b.set_tv_audio_priority(True), ("/system/power/mode/tvAudioPriority", "PUT", {"enabled": True})),
    (lambda b: b.get_power_macro(), ("/system/power/macro", "GET", None)),
    (lambda b: b.set_power_macro(True, False), ("/system/power/macro", "PUT", {"enabled": True, "powerOnTv": False})),
    (lambda b: b.get_product_name(), ("/system/productName", "GET", None)),
    (lambda b: b.set_product_name("Living Room"), ("/system/productName", "PUT", {"name": "Living Room"})),
    (lambda b: b.get_system_state(), ("/system/state", "GET", None)),
    (lambda b: b.get_operational_mode_state(), ("/operationalModeState", "GET", None)),
    (lambda b: b.get_update_status(), ("/system/update/status", "GET", None)),
    (lambda b: b.get_time_zone(), ("/system/timeZone", "GET", None)),
    (lambda b: b.get_language(), ("/system/language", "GET", None)),
    (lambda b: b.get_lightbar(), ("/ui/lightbar", "GET", None)),
    (lambda b: b.get_cast_settings(), ("/cast/settings", "GET", None)),
    (lambda b: b.get_voice_settings(), ("/voice/settings", "GET", None)),
    (lambda b: b.get_configured_devices(), ("/device/configuredDevices", "GET", None)),
    (lambda b: b.get_wan_status(), ("/network/wanStatus", "GET", None)),
    (lambda b: b.get_wifi_profiles(), ("/network/wifi/profile", "GET", None)),
    (lambda b: b.get_bluetooth_mac_address(), ("/bluetooth/macAddr", "GET", None)),
    (lambda b: b.get_bluetooth_device_mode(), ("/bluetooth/deviceMode", "GET", None)),
    (lambda b: b.get_bluetooth_source_list(), ("/bluetooth/source/list", "GET", None)),
])
async def test_new_endpoints_request_shape(call, expected):
    bose, calls = _speaker_recording_requests({"value": 1})
    result = await call(bose)
    assert calls == [expected]
    assert result == {"value": 1}


@pytest.mark.asyncio
@pytest.mark.parametrize("option", ["midrange", "gainOffset", "surroundDelay"])
async def test_new_audio_settings(option):
    bose, calls = _speaker_recording_requests({"value": 10})
    await bose.get_audio_setting(option)
    await bose.set_audio_setting(option, 10)
    assert calls == [("/audio/" + option, "GET", None), ("/audio/" + option, "POST", {"value": 10})]


@pytest.mark.asyncio
async def test_request_error_without_error_body():
    """A non-200 response without an "error" object raises BoseRequestException, not KeyError."""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="dummy_device")
    bose.has_capability = lambda endpoint: True
    class WS:
        async def send(self, message):
            bose._responses.append({"header": {"msgtype": "RESPONSE", "reqID": 1, "status": 500}})
    bose._websocket = WS()
    with pytest.raises(BoseRequestException) as exc:
        await bose._request("/x", "GET")
    assert exc.value.http_status == 500
    assert exc.value.error_status == 999


@pytest.mark.asyncio
async def test_request_without_auth_raises():
    from pybose.BoseSpeaker import BoseAuthMissingException
    bose = BoseSpeaker(host="dummy_host", device_id="dummy_device")
    with pytest.raises(BoseAuthMissingException):
        await bose._request("/system/info", "GET", checkCapabilities=False)


@pytest.mark.asyncio
async def test_request_with_empty_token_auth_sends_an_empty_token():
    bose = BoseSpeaker(
        host="dummy_host",
        device_id="dummy_device",
        bose_auth=BoseAuth(use_empty_token=True),
    )
    sent = []
    class WS:
        async def send(self, message):
            sent.append(json.loads(message))
    bose._websocket = WS()
    await bose._request("/system/info", "GET", waitForResponse=False, checkCapabilities=False)
    assert sent[0]["header"]["token"] == ""


@pytest.mark.asyncio
async def test_request_with_logged_out_auth_raises():
    from pybose.BoseSpeaker import BoseAuthMissingException
    bose = BoseSpeaker(host="dummy_host", device_id="dummy_device", bose_auth=BoseAuth())
    with pytest.raises(BoseAuthMissingException):
        await bose._request("/system/info", "GET", checkCapabilities=False)


def test_enum_constants_compare_to_device_strings():
    from pybose import BoseResponse as BR
    assert BR.BoseHeaderMsgTypeEnum.RESPONSE == "RESPONSE"
    assert BR.CecSettingsSupportedValuesEnum.ON == "ON"
    assert json.dumps({"mode": BR.CecSettingsSupportedValuesEnum.ON}) == '{"mode": "ON"}'
