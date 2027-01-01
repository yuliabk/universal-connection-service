import asyncio
import json
from datetime import date, timedelta

import httpx
import pytest

from universal_connection_service.contracts import ExecutionContext
from universal_connection_service.registry import ConnectorRegistry, Registration
from universal_connection_service.site_connector import (
    ENABLED_ENV,
    SiteConnector,
    SiteConnectorDraft,
    SitePermission,
    check_site_registration,
    draft_from_har,
    load_bundled_site_connector,
    load_site_connector,
    main,
)

SITE = "https://shuttle.example.com"
SEARCH = "shuttles.api_v1_transfers.read"


def permission(**changes):
    return SitePermission(
        **{
            "basis": "written_permission",
            "reference": "Email from the supplier, 2027-01-01",
            "confirmedBy": "Owner",
            "confirmedOn": "2027-01-01",
            **changes,
        }
    )


def call(path, payload, *, method="GET", site=SITE, status=200, headers=(), body=None, mime="application/json"):
    request = {"method": method, "url": site + path, "headers": [{"name": n, "value": v} for n, v in headers]}
    if body is not None:
        request["postData"] = {"mimeType": "application/json", "text": json.dumps(body)}
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return {"request": request, "response": {"status": status, "content": {"mimeType": mime, "text": text}}}


def offer(price, **extra):
    return {"id": "private-id-771", "price": price, "currency": "EUR", **extra}


SEARCHES = [
    call("/api/v1/transfers?from=HER&to=Secretville", {"items": [offer(40), offer(55.5)]}),
    call("/api/v1/transfers?from=ATH&to=Secretville", {"items": [offer(30, note=None)]}),
]


def draft(entries=None, **options):
    return draft_from_har(
        {"log": {"entries": SEARCHES if entries is None else entries}},
        service_id="shuttles",
        name="Shuttles",
        base_url=SITE,
        permission=options.pop("permission", permission()),
        **options,
    )


def context(deadline=2000):
    return ExecutionContext(requestId="r1", userId="u1", organizationId="o1", deadlineMs=deadline)


def connector(answer, *, on=True, source=None, **options):
    calls = []

    def handler(request):
        calls.append(request)
        return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)

    built = SiteConnector(
        source or draft(),
        enabled=lambda: frozenset({"shuttles"} if on else ()),
        transport=httpx.MockTransport(handler),
        min_interval_seconds=options.pop("interval", 0),
    )
    return built, calls


def run(built, input=None, capability=SEARCH, deadline=2000):
    query = {"query": {"from": "HER", "to": "Chania"}} if input is None else input
    return asyncio.run(built.execute(capability, query, context(deadline)))


def test_draft_keeps_shape_and_no_recorded_value():
    entries = [
        *SEARCHES,
        call("/api/v1/stops/dana@mail.example", {"name": "Dana Cohen"}, headers=[("Cookie", "sid=cookie-secret")]),
        call("/api/v1/index", {"dana@mail.example": {"total": 123456}}),
    ]
    text = draft(entries).model_dump_json(by_alias=True)
    for value in ("private-id-771", "Secretville", "Dana", "dana@", "cookie-secret", "123456", "EUR", "55.5"):
        assert value not in text
    assert "/api/v1/stops/{value}" in text
    assert "currency" in text


def test_calls_that_are_not_an_open_search_are_left_out():
    entries = [
        *SEARCHES,
        call("/api/v1/transfers", {}, method="DELETE"),
        call("/api/v1/find", {}, method="POST", body={"a": 1}),
        call("/api/v1/createBooking", {}),
        call("/api/v1/prices", {}, headers=[("Authorization", "Bearer x")]),
        call("/api/v1/prices", {}, headers=[("X-Api-Key", "x")]),
        call("/api/v1/prices?accessToken=x", {}),
        call("/collect", {}, site="https://tracker.example.net"),
        call("/", "<html>", mime="text/html"),
        call("/api/v1/old", {}, status=404),
    ]
    result = draft(entries)
    assert list(result.openapi["paths"]) == ["/api/v1/transfers"]
    assert result.skipped == {
        "not_a_read": 2, "not_a_search": 1, "needs_credentials": 3, "other_site": 1, "not_json": 1, "not_successful": 1,
    }


def test_declared_post_search_is_a_read_and_secret_body_is_refused():
    entries = [call("/api/find", {"items": []}, method="POST", body={"city": "Rome"})]
    source = draft(entries, read_posts=("/api/find",))
    built, calls = connector({"items": []}, source=source)
    schema = built.capability_schemas()[0]
    assert schema.read_only and schema.operation == "read"
    assert run(built, {"body": {"city": "Paris"}}, schema.capability).status == "success"
    assert calls[0].method == "POST"
    with pytest.raises(ValueError, match="needs_credentials"):
        draft([call("/api/find", {}, method="POST", body={"a": {"sessionId": "x"}})], read_posts=("/api/find",))


def test_operator_template_joins_similar_paths():
    entries = [call("/api/hotels/rome", {"a": 1}), call("/api/hotels/paris", {"a": 2})]
    assert list(draft(entries, templates=("/api/hotels/{city}",)).openapi["paths"]) == ["/api/hotels/{city}"]


@pytest.mark.parametrize("site", ["http://a.example", "https://127.0.0.1", "https://localhost", "https://x.internal", "https://u:p@a.example"])
def test_site_must_be_a_public_https_name(site):
    with pytest.raises(ValueError):
        draft_from_har({"log": {"entries": SEARCHES}}, service_id="shuttles", name="S", base_url=site, permission=permission())


def test_edited_draft_cannot_add_a_write():
    data = draft().model_dump(by_alias=True, mode="json")
    operation = data["openapi"]["paths"]["/api/v1/transfers"]["get"]
    for paths in ({"/api/v1/transfers": {"delete": operation}}, {"/api/v1/transfers": {"post": operation}}, {"/api/checkout": {"get": operation}}):
        with pytest.raises(ValueError):
            SiteConnectorDraft.model_validate({**data, "openapi": {**data["openapi"], "paths": paths}})


def test_off_by_default_and_without_a_network_call(monkeypatch):
    monkeypatch.delenv(ENABLED_ENV, raising=False)
    calls = []
    built = SiteConnector(draft(), transport=httpx.MockTransport(lambda r: calls.append(r)), min_interval_seconds=0)
    assert run(built).error.code == "SITE_CONNECTOR_DISABLED"
    monkeypatch.setenv(ENABLED_ENV, "another-site")
    assert run(built).error.code == "SITE_CONNECTOR_DISABLED"
    assert calls == []


def test_expired_permission_stops_drafts_and_calls():
    yesterday = permission(expiresOn=str(date.today() - timedelta(days=1)))
    with pytest.raises(ValueError, match="expired"):
        draft(permission=yesterday)
    built, calls = connector({}, source=draft().model_copy(update={"permission": yesterday}))
    assert run(built).error.code == "SITE_PERMISSION_EXPIRED"
    assert calls == []


def test_search_returns_observed_evidence_and_sends_no_cookie():
    built, calls = connector({"items": [offer(70)]})
    result = run(built)
    assert result.status == "success"
    assert result.data["evidence"] == "observed"
    assert result.data["body"]["items"][0]["price"] == 70
    assert str(calls[0].url) == f"{SITE}/api/v1/transfers?from=HER&to=Chania"
    assert "cookie" not in calls[0].headers and "authorization" not in calls[0].headers


def test_empty_answer_is_a_success_and_not_an_error():
    assert run(connector({"items": []})[0]).data["body"] == {"items": []}


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        (httpx.Response(403), "SITE_BLOCKED"),
        (httpx.Response(429), "SITE_BLOCKED"),
        (httpx.Response(500), "API_HTTP_ERROR"),
        (httpx.Response(302, headers={"location": "https://elsewhere.example"}), "SITE_CHANGED"),
        (httpx.Response(200, text="<html>are you human?</html>"), "SITE_CHANGED"),
        ({"items": [{"id": "1", "currency": "EUR"}]}, "SITE_CHANGED"),
        ({"items": [offer("seventy")]}, "SITE_CHANGED"),
        ({"results": []}, "SITE_CHANGED"),
    ],
)
def test_block_and_change_are_errors_not_empty_results(answer, code):
    built, calls = connector(answer)
    result = run(built)
    assert (result.status, result.error.code, result.data) == ("failed", code, None)
    assert len(calls) == 1


def test_unknown_input_is_refused_before_the_call():
    built, calls = connector({})
    assert run(built, {"query": {"from": "HER", "to": "X", "admin": "1"}}).error.code == "INVALID_INPUT"
    assert run(built, {"headers": {"Cookie": "x"}}).error.code == "INVALID_INPUT"
    assert run(built, capability="other").error.code == "CAPABILITY_UNAVAILABLE"
    assert calls == []


def test_calls_are_spaced():
    built, calls = connector({"items": []}, interval=60)
    assert run(built).status == "success"
    assert run(built).error.code == "SITE_RATE_LIMITED"
    assert len(calls) == 1


class Evidence:
    def __init__(self):
        self.items = []

    def append_evidence(self, item):
        self.items.append(item)


@pytest.mark.parametrize(("answer", "status"), [({"items": [offer(1)]}, "validated"), (httpx.Response(403), "sandboxed")])
def test_live_check_validates_but_never_trusts(answer, status):
    registry, evidence = ConnectorRegistry(), Evidence()
    registration = Registration(connector(answer)[0], status="generated", organization_id="o1")
    registry.register(registration)
    searches = {SEARCH: {"query": {"from": "HER", "to": "Chania"}}}
    asyncio.run(check_site_registration(registration, searches, context(), evidence_store=evidence))
    assert registration.status == status
    assert registry.trusted("shuttles", SEARCH, "o1") is None
    assert "Chania" not in evidence.items[0].model_dump_json()


def test_command_line_writes_a_loadable_draft(tmp_path, capsys):
    (tmp_path / "site.har").write_text(json.dumps({"log": {"entries": SEARCHES}}))
    (tmp_path / "permission.json").write_text(permission().model_dump_json(by_alias=True))
    out = tmp_path / "draft.json"
    args = ["draft", str(tmp_path / "site.har"), "--service", "shuttles", "--name", "Shuttles", "--site", SITE,
            "--permission", str(tmp_path / "permission.json"), "--out", str(out)]
    assert main(args) == 0
    assert SEARCH in capsys.readouterr().out
    assert load_site_connector(out).manifest().capabilities == (SEARCH,)
    (tmp_path / "site.har").write_text("{}")
    assert main(args) == 2


def test_works_through_the_normal_execution_service_once_trusted():
    from universal_connection_service.contracts import ConnectionRequest
    from universal_connection_service.service import ConnectionService

    registry = ConnectorRegistry()
    registration = Registration(connector({"items": [offer(70)]})[0], status="validated", organization_id="o1")
    registry.register(registration)
    request = ConnectionRequest(
        requestId="r1",
        actor={"userId": "u1", "organizationId": "o1", "agentId": "a1"},
        service={"id": "shuttles", "name": "Shuttles"},
        capability=SEARCH,
        operation="read",
        input={"query": {"from": "HER", "to": "Chania"}},
    )
    service = ConnectionService(registry)
    assert asyncio.run(service.execute(request, context())).error.code == "CONNECTION_UNAVAILABLE"
    registration.set_status("trusted", approval_id="approved-by-owner")
    result = asyncio.run(service.execute(request, context()))
    assert result.status == "success" and result.audit_id and result.data["evidence"] == "observed"


def test_client_name_is_sent_and_cannot_pretend_to_be_a_browser():
    built, calls = connector({"items": []}, source=draft(user_agent="site-external-client"))
    assert run(built).status == "success"
    assert calls[0].headers["user-agent"] == "site-external-client"
    for name in ("Mozilla/5.0", "Googlebot", "a\r\nCookie: x"):
        with pytest.raises(ValueError):
            draft(user_agent=name)


TLV = "e83f763b-b7d7-479e-b172-ae981ddc6de5"


def test_bundled_flight_board_is_off_and_reads_only_its_own_dataset(monkeypatch):
    monkeypatch.delenv(ENABLED_ENV, raising=False)
    calls = []
    built = load_bundled_site_connector(
        "tlv-flights", transport=httpx.MockTransport(lambda r: calls.append(r)), min_interval_seconds=0
    )
    good = {"query": {"resource_id": TLV, "limit": 5}}
    assert run(built, good, "tlv-flights.board.read").error.code == "SITE_CONNECTOR_DISABLED"
    monkeypatch.setenv(ENABLED_ENV, "tlv-flights")
    for query in ({"resource_id": "another", "limit": 5}, {"resource_id": TLV, "limit": 100000}, {"resource_id": TLV}):
        assert run(built, {"query": query}, "tlv-flights.board.read").error.code == "INVALID_INPUT"
    assert calls == []
    with pytest.raises(ValueError):
        load_bundled_site_connector("../secrets")
