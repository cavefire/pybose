"""Unit tests for the light bar, TV control, remote setup, calibration, playback,
grouping, update and video endpoints of BoseSpeaker."""

from typing import Any, Dict, List, Optional, Tuple

import pytest

from pybose.BoseAuth import BoseAuth
from pybose.BoseSpeaker import BoseFunctionNotSupportedException, BoseSpeaker

RESPONSE: Dict[str, Any] = {"ok": True}


def _speaker() -> Tuple[BoseSpeaker, List[Tuple[str, str, Optional[Dict[str, Any]]]]]:
    """Return a speaker whose requests are recorded instead of sent."""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    calls: List[Tuple[str, str, Optional[Dict[str, Any]]]] = []

    async def fake_request(
        resource: str, method: str, body: Optional[Dict[str, Any]] = None, **kwargs: Any
    ) -> Dict[str, Any]:
        assert kwargs.get("checkCapabilities", True), "endpoints must check capabilities"
        calls.append((resource, method, body))
        return RESPONSE

    bose._request = fake_request  # type: ignore[method-assign, assignment]
    return bose, calls


# (method name, args, kwargs, resource, HTTP method, body)
CASES = [
    # Light bar
    ("set_lightbar", ("NOTIFICATION",), {}, "/ui/lightbar", "PUT",
     {"nextValue": {"value": "NOTIFICATION", "transition": "SMOOTH", "repeat": False}}),
    ("set_lightbar", ("AP_SETUP_HOLD",), {"transition": "IMMEDIATE", "repeat": True},
     "/ui/lightbar", "PUT",
     {"nextValue": {"value": "AP_SETUP_HOLD", "transition": "IMMEDIATE", "repeat": True}}),
    ("stop_lightbar", (), {}, "/ui/lightbar", "DELETE", None),
    # TV and connected devices
    ("get_assumed_tvs", (), {}, "/device/assumed/TVs", "GET", None),
    ("get_assumed_sources", (), {}, "/device/assumed/sources", "GET", None),
    ("set_device_input", ("HDMI2",), {}, "/device/input/select", "PUT", {"input": "HDMI2"}),
    ("set_peripheral_power", ("TV", "OFF"), {}, "/device/peripheral/power", "PUT",
     {"peripheral": "TV", "power": "OFF"}),
    ("set_peripheral_channel", ("101",), {}, "/device/peripheral/channel", "PUT",
     {"channel": "101"}),
    ("change_peripheral_channel", (-1,), {}, "/device/peripheral/channel/delta", "PUT",
     {"delta": -1}),
    ("launch_peripheral_app", ("DEVICE_APP_NETFLIX",), {}, "/device/peripheral/launch", "PUT",
     {"source": "DEVICE_APP_NETFLIX"}),
    ("setup_device", ({"controlType": "DEVICE_CONTROL_TYPE_CEC", "deviceType": "DEVICE_TYPE_TV"},),
     {}, "/device/setup", "POST",
     {"controlType": "DEVICE_CONTROL_TYPE_CEC", "deviceType": "DEVICE_TYPE_TV"}),
    ("configure_device", ({"id": "TV", "config": {"friendlyName": "FRIENDLY_NAME_TV"}},), {},
     "/device/configure", "PUT", {"id": "TV", "config": {"friendlyName": "FRIENDLY_NAME_TV"}}),
    ("set_device_cable_info", ({"cableProvider": "Acme", "zipcode": "12345"},), {},
     "/device/configure/cableInfo", "PUT", {"cableProvider": "Acme", "zipcode": "12345"}),
    ("remove_device", ("SLOT_0",), {}, "/device/remove", "PUT", {"id": "SLOT_0"}),
    # Remote setup
    ("get_remote_integration", (), {}, "/remote/integration", "GET", None),
    ("set_remote_integration", ("ACTION_CANCEL",), {}, "/remote/integration", "PUT",
     {"action": "ACTION_CANCEL"}),
    ("set_remote_integration", ("ACTION_START",),
     {"device_type": "DEVICE_TYPE_TV", "device_brand": "Sony", "input_route": "INPUT_ROUTE_TV",
      "response": "YES"},
     "/remote/integration", "PUT",
     {"action": "ACTION_START", "deviceType": "DEVICE_TYPE_TV", "deviceBrand": "Sony",
      "inputRoute": "INPUT_ROUTE_TV", "response": "YES"}),
    ("get_remote_brand_list", ("DEVICE_TYPE_TV",), {}, "/remote/integration/brandList", "POST",
     {"deviceType": "DEVICE_TYPE_TV"}),
    ("get_remote_brand_list", ("DEVICE_TYPE_TV",), {"filter": "So"},
     "/remote/integration/brandList", "POST", {"deviceType": "DEVICE_TYPE_TV", "filter": "So"}),
    ("set_remote_direct_entry", ("DEVICE_TYPE_TV", "Sony", "KD-55"), {},
     "/remote/integration/directEntry", "PUT",
     {"deviceType": "DEVICE_TYPE_TV", "brand": "Sony", "model": "KD-55"}),
    # Calibration and speaker test
    ("get_adaptiq", (), {}, "/adaptiq", "GET", None),
    ("set_adaptiq", ("ACTION_ENTER",), {}, "/adaptiq", "PUT", {"action": "ACTION_ENTER"}),
    ("set_adaptiq", ("ACTION_ADVANCE",), {"mode": "MODE_X"}, "/adaptiq", "PUT",
     {"action": "ACTION_ADVANCE", "mode": "MODE_X"}),
    ("play_accessory_tones", (), {"subs": True}, "/accessories/playTones", "PUT",
     {"rears": False, "subs": True}),
    # Model-specific audio settings
    ("get_mount_orientation", (), {}, "/audio/mountOrientation", "GET", None),
    ("set_mount_orientation", ("MOUNT_ON_WALL",), {}, "/audio/mountOrientation", "PUT",
     {"orientation": "MOUNT_ON_WALL"}),
    ("get_upmixer", (), {}, "/audio/upmixerSelect", "GET", None),
    ("set_upmixer", ("UPMIXER_SELECT_DOLBY_UPMIXER",), {}, "/audio/upmixerSelect", "PUT",
     {"value": "UPMIXER_SELECT_DOLBY_UPMIXER"}),
    # Playback
    ("set_favorite", (True,), {}, "/content/nowPlaying/favorite", "POST", {"favorite": "YES"}),
    ("set_favorite", (False,), {}, "/content/nowPlaying/favorite", "POST", {"favorite": "NO"}),
    ("set_rating", ("UP",), {}, "/content/nowPlaying/rating", "POST", {"rating": "UP"}),
    ("select_last_source", (), {}, "/content/selectLastSource", "GET", None),
    ("select_last_streaming_source", (), {}, "/content/selectLastStreamingSource", "GET", None),
    ("volume_up", (), {}, "/audio/volume/increment", "PUT", {}),
    ("volume_down", (), {"delta": 5}, "/audio/volume/decrement", "PUT", {"delta": 5}),
    # Grouping
    ("get_active_group_status", ("g1",), {}, "/grouping/activeGroups/status", "GET",
     {"activeGroupId": "g1"}),
    ("get_active_group_product_status", ("g1",), {"group_type": "STEREO"},
     "/grouping/activeGroups/productStatus", "GET",
     {"activeGroupId": "g1", "groupType": "STEREO"}),
    ("leave_active_group", ("g1",), {}, "/grouping/activeGroups/leave", "POST",
     {"activeGroupId": "g1"}),
    ("leave_active_group", ("g1",), {"reason": "user"}, "/grouping/activeGroups/leave", "POST",
     {"activeGroupId": "g1", "reason": "user"}),
    # Software update
    ("start_update", (), {}, "/system/update/start", "PUT", {"delay": 0}),
    ("start_update", (60,), {}, "/system/update/start", "PUT", {"delay": 60}),
    # Video
    ("get_video_format", (), {}, "/video/format", "GET", None),
    ("get_hpd_delay", (), {}, "/video/source/hpdDelay", "GET", None),
    ("set_hpd_delay", (500,), {}, "/video/source/hpdDelay", "PUT", {"value": 500}),
    ("get_physical_address_mode", (), {}, "/video/source/physicalAddressMode", "GET", None),
    ("set_physical_address_mode", (True,), {}, "/video/source/physicalAddressMode", "PUT",
     {"saveAddress": True}),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name, args, kwargs, resource, method, body",
    CASES,
    ids=[f"{c[0]}-{i}" for i, c in enumerate(CASES)],
)
async def test_endpoint_request(
    name: str,
    args: Tuple[Any, ...],
    kwargs: Dict[str, Any],
    resource: str,
    method: str,
    body: Optional[Dict[str, Any]],
) -> None:
    bose, calls = _speaker()
    result = await getattr(bose, name)(*args, **kwargs)
    assert calls == [(resource, method, body)]
    assert result == RESPONSE


@pytest.mark.asyncio
async def test_unadvertised_endpoint_is_refused() -> None:
    """Methods check the device's capabilities before sending anything."""
    auth = BoseAuth()
    auth.set_access_token("dummy_token", "dummy_refresh_token", "dummy_person_id")
    bose = BoseSpeaker(bose_auth=auth, host="dummy_host", device_id="device1")
    bose._capabilities = {
        "group": [
            {
                "apiGroup": "ProductController",
                "endpoints": [{"endpoint": "/audio/bass"}],
                "version": 1.0,
            }
        ]
    }
    with pytest.raises(BoseFunctionNotSupportedException):
        await bose.get_mount_orientation()
    with pytest.raises(BoseFunctionNotSupportedException):
        await bose.set_lightbar("NOTIFICATION")


@pytest.mark.asyncio
async def test_setup_device_does_not_change_the_callers_dict() -> None:
    bose, calls = _speaker()
    device: Dict[str, Any] = {"controlType": "DEVICE_CONTROL_TYPE_CEC"}
    await bose.setup_device(device)  # type: ignore[arg-type]
    assert calls[0][2] is not device
    assert device == {"controlType": "DEVICE_CONTROL_TYPE_CEC"}
