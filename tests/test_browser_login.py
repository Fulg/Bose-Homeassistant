"""Tests for signing in with a browser, for accounts without a password."""

import json
import time
from types import SimpleNamespace

from bose import config_flow
import jwt
from pybose.BoseAuth import BoseAuth
import pytest

CODE = "the-code"


class FakeHass:
    """The little of Home Assistant the flow steps use."""

    config = SimpleNamespace(language="en")

    async def async_add_executor_job(self, func, *args):
        return func(*args)


class FakeResponse:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self.text = json.dumps(body)
        self._body = body

    def json(self):
        return self._body


@pytest.fixture
def bose_cloud(monkeypatch):
    """Answer the two token requests that follow a browser sign-in."""
    cloud = SimpleNamespace(code_status=200)

    def post(url, **kwargs):
        if "myboseid.bose.com" in url:
            return FakeResponse(
                cloud.code_status, {"id_token": "id", "refresh_token": "azure"}
            )
        token = jwt.encode({"exp": int(time.time()) + 3600}, "k" * 32)
        return FakeResponse(
            200,
            {"access_token": token, "refresh_token": "r", "bosePersonID": "person-1"},
        )

    class OfflineAuth(BoseAuth):
        def __init__(self):
            super().__init__()
            self._session.post = post

    async def translations(*args, **kwargs):
        return {}

    monkeypatch.setattr(config_flow, "BoseAuth", OfflineAuth)
    monkeypatch.setattr(
        config_flow.translation_helper, "async_get_translations", translations
    )
    return cloud


def make_flow(ips=("10.0.0.2",)):
    flow = config_flow.BoseConfigFlow()
    flow.hass = FakeHass()
    flow.handler = "bose"
    flow.flow_id = "flow"
    flow.context = {}
    flow.discovered_ips = list(ips)
    return flow


def record_device_info(flow):
    """Replace the speaker lookup, remembering what it was asked."""
    calls = []

    async def device_info(mail, password, ip):
        calls.append((mail, password, ip, flow._auth.get_azure_refresh_token()))
        return {"type": "create_entry"}

    flow._get_device_info = device_info
    return calls


@pytest.mark.parametrize(
    ("step", "password_step"),
    [
        ("async_step_user", "password"),
        ("async_step_zeroconf_confirm", "zeroconf_password"),
        ("async_step_reauth_confirm", "reauth_password"),
    ],
)
async def test_both_sign_in_methods_are_offered(step, password_step):
    flow = make_flow()
    flow._discovered_device = {"name": "Kitchen", "ip": "10.0.0.2"}
    flow._reauth_entry = SimpleNamespace(data={"name": "Kitchen"})

    result = await getattr(flow, step)()

    assert result["type"] == "menu"
    assert result["menu_options"] == [password_step, "browser"]


async def test_browser_step_shows_a_sign_in_link(bose_cloud):
    result = await make_flow().async_step_browser()

    url = result["description_placeholders"]["url"]
    assert url.startswith("https://myboseid.bose.com/")
    # Bose puts the code on a page, where it can be copied from the console.
    assert "response_mode=form_post" in url
    assert [str(key) for key in result["data_schema"].schema] == [
        "mail",
        "code",
        "device",
    ]


async def test_browser_sign_in_adds_the_selected_speaker(bose_cloud):
    flow = make_flow()
    calls = record_device_info(flow)
    await flow.async_step_browser()

    await flow.async_step_browser(
        {"mail": "me@example.com", "code": CODE, "device": "10.0.0.2"}
    )

    assert calls == [("me@example.com", None, "10.0.0.2", "azure")]


async def test_browser_sign_in_can_ask_for_the_address(bose_cloud):
    flow = make_flow()
    await flow.async_step_browser()

    result = await flow.async_step_browser(
        {"mail": "me@example.com", "code": CODE, "device": "manual"}
    )

    assert result["step_id"] == "manual_ip"


async def test_browser_sign_in_adds_a_discovered_speaker(bose_cloud):
    flow = make_flow()
    flow._discovered_device = {"name": "Kitchen", "ip": "10.0.0.9"}
    calls = record_device_info(flow)
    form = await flow.async_step_browser()
    assert "device" not in form["data_schema"].schema

    await flow.async_step_browser({"mail": "me@example.com", "code": CODE})

    assert calls == [("me@example.com", None, "10.0.0.9", "azure")]


async def test_refused_code_shows_why_and_can_be_retried(bose_cloud):
    flow = make_flow()
    calls = record_device_info(flow)
    first = await flow.async_step_browser()
    user_input = {"mail": "me@example.com", "code": CODE, "device": "10.0.0.2"}

    bose_cloud.code_status = 400
    result = await flow.async_step_browser(user_input)

    assert result["errors"] == {"base": "login_failed"}
    assert "authorization code" in result["description_placeholders"]["reason"]
    # The same link still works, so the user can sign in again right away.
    assert (
        result["description_placeholders"]["url"]
        == first["description_placeholders"]["url"]
    )

    bose_cloud.code_status = 200
    await flow.async_step_browser(user_input)
    assert len(calls) == 1


@pytest.mark.parametrize(
    ("old_person", "reason"),
    [("person-1", "reauth_successful"), ("someone-else", "wrong_account")],
)
async def test_browser_sign_in_reauthenticates(
    bose_cloud, monkeypatch, old_person, reason
):
    flow = make_flow()
    flow._reauth_entry = SimpleNamespace(
        data={"name": "Kitchen", "mail": "me@example.com", "bose_person_id": old_person}
    )
    saved = {}

    def update_and_abort(entry, data):
        saved.update(data)
        return flow.async_abort(reason="reauth_successful")

    monkeypatch.setattr(flow, "async_update_reload_and_abort", update_and_abort)
    await flow.async_step_browser()

    result = await flow.async_step_browser(
        {"mail": "me@example.com", "code": CODE}
    )

    assert result["reason"] == reason
    if reason == "reauth_successful":
        assert saved["azure_refresh_token"] == "azure"
        assert saved["refresh_token"] == "r"


async def test_a_waiting_discovery_does_not_abort_a_finished_sign_in(
    bose_cloud, monkeypatch
):
    """The user signed in by hand while the speaker was also discovered."""
    flow = make_flow()
    unique_id_calls = []

    async def fetch(auth, ip):
        return "guid-1", {"name": "Kitchen", "serialNumber": "S1"}

    async def set_unique_id(unique_id, **kwargs):
        unique_id_calls.append(kwargs)

    monkeypatch.setattr(config_flow, "async_fetch_speaker_info", fetch)
    monkeypatch.setattr(flow, "async_set_unique_id", set_unique_id)
    monkeypatch.setattr(flow, "_abort_if_unique_id_configured", lambda **kw: None)
    monkeypatch.setattr(flow, "_entry_for_guid", lambda guid: None)
    monkeypatch.setattr(flow, "async_create_entry", lambda **kw: kw)
    await flow.async_step_browser()

    result = await flow.async_step_browser(
        {"mail": "me@example.com", "code": CODE, "device": "10.0.0.2"}
    )

    assert result["data"]["guid"] == "guid-1"
    assert unique_id_calls == [{"raise_on_progress": False}]
