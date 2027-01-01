"""Connector drafts for suppliers that only have a website.

A browser recording (HAR) of a site is reduced to the *shape* of its JSON calls
and turned into an OpenAPI document that the existing OpenAPI adapter can run.
Nothing else of the recording is kept: no headers, cookies, query values, bodies
or response values.

Boundaries:

- off unless `UCS_SITE_CONNECTORS` names the service; checked on every call;
- needs a recorded permission from the site, which can expire;
- search only: GET, plus POST paths an operator explicitly declares as reads;
- calls that carry credentials are left out, never replayed;
- a block by the site is an error, never something to work around.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import ipaddress
import json
import os
import re
import sys
import time
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qsl, unquote, urlsplit
from uuid import uuid4

import httpx
from jsonschema import Draft202012Validator
from pydantic import Field, field_validator, model_validator

from .capability_schemas import CapabilitySchema
from .contracts import ConnectionError, ConnectorManifest, ConnectorResult, ExecutionContext, Model
from .openapi_adapter import OpenAPIConnectorAdapter, compile_openapi_connector
from .persistence import EvidenceRecord, EvidenceStore
from .registry import Registration

ENABLED_ENV = "UCS_SITE_CONNECTORS"
MAX_HAR_BYTES = 100 * 1024 * 1024
MAX_SCHEMA_DEPTH = 12
MAX_OBJECT_KEYS = 80

_LITERAL_SEGMENT = re.compile(r"^(?:[A-Za-z][A-Za-z_\-]{0,39}|v\d{1,3}|[A-Za-z][A-Za-z_\-]{0,35}\.(?:json|php|aspx|ashx))$")
_FIELD_NAME = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$\-]{0,63}$")
_SECRET_NAME = re.compile(
    r"(?:^|[_\-.])(?:token|secret|password|passwd|pwd|auth|authorization|session|sessionid|sid|jwt|csrf|xsrf|"
    r"signature|sig|apikey|key|credential|credentials)(?:$|[_\-.])",
    re.IGNORECASE,
)
# A word in a path that means the call changes something, pays, or opens an account.
_WRITE_WORDS = {
    "book", "booking", "bookings", "order", "orders", "pay", "payment", "payments", "checkout", "purchase", "buy",
    "cancel", "cancellation", "refund", "reserve", "reservation", "reservations", "issue", "create", "update",
    "delete", "remove", "save", "submit", "send", "login", "logout", "signin", "signup", "register", "password",
    "account", "user", "users", "profile", "customer", "customers", "passenger", "passengers", "graphql",
}


def _words(value: str) -> set[str]:
    """Split snake, kebab and camelCase names, so `createBooking` is caught too."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", value)
    return {word.lower() for word in re.split(r"[^A-Za-z]+", spaced) if word}


def _secret_name(name: str) -> bool:
    snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return bool(_SECRET_NAME.search(snake) or _SECRET_NAME.search(name))


class SitePermission(Model):
    """Who allowed this connection. Without it there is no draft and no call."""

    basis: Literal["own_site", "written_permission", "terms_allow"]
    reference: str = Field(min_length=5, description="Where the permission can be found, such as an email subject and date")
    confirmed_by: str = Field(alias="confirmedBy", min_length=2)
    confirmed_on: date = Field(alias="confirmedOn")
    expires_on: date | None = Field(alias="expiresOn", default=None)

    def active(self, today: date | None = None) -> bool:
        return self.expires_on is None or (today or date.today()) <= self.expires_on


class SiteConnectorDraft(Model):
    service_id: str = Field(alias="serviceId", pattern=r"^[a-z0-9][a-z0-9\-]{1,62}$")
    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    base_url: str = Field(alias="baseUrl")
    permission: SitePermission
    # Only the client name that the site itself asks programs to send.
    user_agent: str | None = Field(alias="userAgent", default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._/\- ]{2,80}$")
    openapi: dict[str, Any]
    skipped: dict[str, int] = Field(default_factory=dict)
    warnings: tuple[str, ...] = ()

    @field_validator("base_url")
    @classmethod
    def public_https_origin(cls, value: str) -> str:
        return _origin(value)

    @field_validator("user_agent")
    @classmethod
    def not_a_browser(cls, value: str | None) -> str | None:
        if value and re.search(r"mozilla|chrome|safari|firefox|edge|opera|webkit|bot", value, re.IGNORECASE):
            raise ValueError("the client name must not pretend to be a browser or a search engine")
        return value

    @model_validator(mode="after")
    def reads_only(self):
        # A draft is a file a person may edit, so the limits are checked again on load.
        for path, item in self.openapi.get("paths", {}).items():
            if any(_words(part) & _WRITE_WORDS for part in path.split("/") if not part.startswith("{")):
                raise ValueError("site connector drafts are limited to search paths")
            for method, operation in item.items():
                if method != "get" and not (method == "post" and operation.get("x-ucs-read-post") is True):
                    raise ValueError("site connector drafts are limited to read operations")
        return self


def _origin(value: str) -> str:
    parsed = urlsplit(value)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or not host or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("site address must be a plain HTTPS address")
    if parsed.path not in {"", "/"}:
        raise ValueError("site address must not contain a path")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("site address must be a host name, not an IP address")
    if "." not in host or host.endswith((".local", ".internal", ".localhost", ".lan")):
        raise ValueError("site address must be public")
    port = f":{parsed.port}" if parsed.port and parsed.port != 443 else ""
    return f"https://{host}{port}"


# --- Shape inference: types and field names only, never values ---------------


def _shape(samples: list[Any], depth: int = 0) -> dict[str, Any]:
    present = [item for item in samples if item is not None]
    if not present or depth >= MAX_SCHEMA_DEPTH:
        return {}
    types: set[str] = set()
    for item in present:
        if isinstance(item, bool):
            types.add("boolean")
        elif isinstance(item, (int, float)):
            types.add("number")
        elif isinstance(item, str):
            types.add("string")
        elif isinstance(item, list):
            types.add("array")
        else:
            types.add("object")

    result: dict[str, Any] = {"type": sorted(types | {"null"})}
    if "object" in types:
        objects = [item for item in present if isinstance(item, dict)]
        keys = {key for item in objects for key in item}
        # Objects keyed by data (an id, an email) would put values into the draft.
        if len(keys) <= MAX_OBJECT_KEYS and all(_FIELD_NAME.match(key) for key in keys):
            result["properties"] = {
                key: _shape([item[key] for item in objects if key in item], depth + 1) for key in sorted(keys)
            }
            # One sample does not prove that a field is always there.
            required = sorted(key for key in keys if all(key in item for item in objects))
            if len(objects) >= 2 and required:
                result["required"] = required
    if "array" in types:
        result["items"] = _shape([child for item in present if isinstance(item, list) for child in item], depth + 1)
    return result


# --- Recording -> draft --------------------------------------------------------


def _template(path: str, templates: tuple[str, ...]) -> str:
    segments = [unquote(part) for part in path.split("/") if part]
    for template in templates:
        wanted = [part for part in template.split("/") if part]
        if len(wanted) == len(segments) and all(
            want.startswith("{") or want == got for want, got in zip(wanted, segments)
        ):
            return "/" + "/".join(wanted)
    rendered = []
    count = 0
    for segment in segments:
        if _LITERAL_SEGMENT.match(segment):
            rendered.append(segment)
        else:
            count += 1
            rendered.append("{value" + (str(count) if count > 1 else "") + "}")
    return "/" + "/".join(rendered)


def _json_body(content: dict[str, Any]) -> Any:
    text = content.get("text")
    if not isinstance(text, str) or "json" not in str(content.get("mimeType", "")).lower():
        raise ValueError("not JSON")
    if content.get("encoding") == "base64":
        text = base64.b64decode(text).decode("utf-8")
    return json.loads(text)


def _secret_keys(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_secret_name(str(key)) or _secret_keys(child) for key, child in value.items())
    if isinstance(value, list):
        return any(_secret_keys(child) for child in value)
    return False


def _header_names(request: dict[str, Any]) -> set[str]:
    return {str(item.get("name", "")).lower() for item in request.get("headers") or [] if isinstance(item, dict)}


def _capability(service_id: str, method: str, path: str) -> str:
    words = [part.lower() for part in re.split(r"[^A-Za-z0-9]+", path) if part]
    return ".".join([service_id, "_".join(words) or "root", "search" if method == "post" else "read"])


def draft_from_har(
    har: dict[str, Any],
    *,
    service_id: str,
    name: str,
    base_url: str,
    permission: SitePermission,
    version: str = "0.1.0",
    read_posts: tuple[str, ...] = (),
    templates: tuple[str, ...] = (),
    user_agent: str | None = None,
) -> SiteConnectorDraft:
    """Reduce a browser recording to a reviewable draft. Makes no network call."""
    origin = _origin(base_url)
    if not permission.active():
        raise ValueError("the site permission has expired")
    entries = (har.get("log") or {}).get("entries") if isinstance(har, dict) else None
    if not isinstance(entries, list):
        raise ValueError("the file is not a browser recording (HAR)")

    skipped: dict[str, int] = {}
    groups: dict[tuple[str, str], list[tuple[dict[str, str], Any, Any]]] = {}
    cookies_seen = False

    def skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    for entry in entries:
        request = entry.get("request") if isinstance(entry, dict) else None
        response = entry.get("response") if isinstance(entry, dict) else None
        if not isinstance(request, dict) or not isinstance(response, dict):
            skip("unreadable")
            continue
        parsed = urlsplit(str(request.get("url", "")))
        try:
            same_site = _origin(f"{parsed.scheme}://{parsed.netloc}") == origin
        except ValueError:
            same_site = False
        if not same_site:
            skip("other_site")
            continue
        status = response.get("status")
        if not isinstance(status, int) or not 200 <= status < 300:
            skip("not_successful")
            continue
        try:
            payload = _json_body(response.get("content") or {})
        except (ValueError, UnicodeDecodeError):
            skip("not_json")
            continue

        method = str(request.get("method", "")).lower()
        path = _template(parsed.path, templates)
        if any(_words(unquote(part)) & _WRITE_WORDS for part in parsed.path.split("/")):
            skip("not_a_search")
            continue
        if method not in {"get", "post"} or (method == "post" and path not in read_posts):
            skip("not_a_read")
            continue

        headers = _header_names(request)
        query = dict(parse_qsl(parsed.query, keep_blank_values=True))
        body = None
        if method == "post":
            try:
                body = _json_body(request.get("postData") or {})
            except (ValueError, UnicodeDecodeError):
                skip("not_json")
                continue
        if (
            any(_secret_name(header) for header in headers - {"cookie"})
            or any(_secret_name(key) for key in query)
            or _secret_keys(body)
        ):
            skip("needs_credentials")
            continue
        if not all(_FIELD_NAME.match(key) for key in query):
            skip("unclear_parameters")
            continue
        cookies_seen = cookies_seen or "cookie" in headers or bool(request.get("cookies"))
        groups.setdefault((path, method), []).append((query, body, payload))

    if not groups:
        reasons = ", ".join(f"{key}: {value}" for key, value in sorted(skipped.items())) or "empty recording"
        raise ValueError(f"no usable search call was found ({reasons})")

    paths: dict[str, Any] = {}
    taken: set[str] = set()
    for (path, method), samples in sorted(groups.items()):
        queries = [sample[0] for sample in samples]
        capability = _capability(service_id, method, path)
        while capability in taken:
            capability += "_x"
        taken.add(capability)
        parameters: list[dict[str, Any]] = [
            {"name": item, "in": "path", "required": True, "schema": {"type": ["string", "number"]}}
            for item in re.findall(r"\{([^{}]+)\}", path)
        ]
        for key in sorted({key for query in queries for key in query}):
            parameters.append(
                {
                    "name": key,
                    "in": "query",
                    "required": len(queries) >= 2 and all(key in query for query in queries),
                    "schema": {"type": ["string", "number", "boolean"]},
                }
            )
        operation: dict[str, Any] = {
            "operationId": capability,
            "x-ucs-capability": capability,
            "summary": f"{name}: {method.upper()} {path}",
            "parameters": parameters,
            "responses": {
                "200": {
                    "description": f"Shape seen in {len(samples)} recorded answer(s)",
                    "content": {"application/json": {"schema": _shape([sample[2] for sample in samples])}},
                }
            },
        }
        if method == "post":
            operation["x-ucs-read-post"] = True
            operation["requestBody"] = {
                "required": True,
                "content": {"application/json": {"schema": _shape([sample[1] for sample in samples])}},
            }
        paths.setdefault(path, {})[method] = operation

    warnings = ["Review every path and field name before use: a name can still be personal data."]
    if cookies_seen:
        warnings.append("The site used cookies. The connector sends none, so a live check decides if it works without them.")
    if any(len(samples) == 1 for samples in groups.values()):
        warnings.append("Some calls were recorded once. Record two different searches for a more reliable shape.")
    return SiteConnectorDraft(
        serviceId=service_id,
        name=name,
        version=version,
        baseUrl=origin,
        permission=permission,
        userAgent=user_agent,
        openapi={"openapi": "3.1.0", "info": {"title": name, "version": version}, "paths": paths},
        skipped=skipped,
        warnings=tuple(warnings),
    )


# --- Running a draft -------------------------------------------------------------


def enabled_services() -> frozenset[str]:
    """Services switched on in this application. Unset or empty means none."""
    return frozenset(item.strip() for item in os.getenv(ENABLED_ENV, "").split(",") if item.strip())


def _failure(code: str, message: str, *, retryable: bool = False, user_action: bool = False) -> ConnectorResult:
    return ConnectorResult(
        status="failed",
        error=ConnectionError(code=code, message=message, retryable=retryable, userActionRequired=user_action),
    )


class SiteConnector:
    """ConnectorContract over a draft.

    Wraps the OpenAPI adapter instead of extending it, so code that rebuilds
    plain OpenAPI adapters can never drop the checks made here.
    """

    def __init__(
        self,
        draft: SiteConnectorDraft,
        *,
        enabled: Callable[[], frozenset[str]] = enabled_services,
        transport: httpx.AsyncBaseTransport | None = None,
        min_interval_seconds: float = 1.0,
    ) -> None:
        self.draft = draft
        self._enabled = enabled
        self._transport = transport
        self._interval = min_interval_seconds
        self._next_call = 0.0
        compiled = compile_openapi_connector(
            draft.openapi,
            connector_id=f"site-{draft.service_id}",
            service_id=draft.service_id,
            name=draft.name,
            version=draft.version,
            base_url=draft.base_url,
        ).connector
        self._config = compiled.config
        self._manifest = compiled.manifest()
        self._schemas = tuple(
            # Only reads can be in a draft, including the POST searches an operator declared.
            schema.model_copy(update={"operation": "read", "read_only": True})
            for schema in compiled.capability_schemas()
        )
        self._inputs = {item.capability: Draft202012Validator(item.input_schema) for item in self._schemas}
        self._answers = {
            operation["x-ucs-capability"]: Draft202012Validator(
                operation["responses"]["200"]["content"]["application/json"]["schema"]
            )
            for item in draft.openapi["paths"].values()
            for operation in item.values()
        }

    def manifest(self) -> ConnectorManifest:
        return self._manifest

    def capability_schemas(self) -> tuple[CapabilitySchema, ...]:
        return self._schemas

    def _stopped(self) -> ConnectorResult | None:
        if self.draft.service_id not in self._enabled():
            return _failure("SITE_CONNECTOR_DISABLED", "This site connector is switched off", user_action=True)
        if not self.draft.permission.active():
            return _failure("SITE_PERMISSION_EXPIRED", "The permission for this site has expired", user_action=True)
        return None

    async def health_check(self, ctx: ExecutionContext) -> bool:
        return self._stopped() is None and ctx.deadline_ms > 0

    async def execute(self, capability: str, input: dict[str, Any], ctx: ExecutionContext) -> ConnectorResult:
        stopped = self._stopped()
        if stopped is not None:
            return stopped
        if capability not in self._inputs:
            return _failure("CAPABILITY_UNAVAILABLE", "Connector does not expose the requested capability")
        if not self._inputs[capability].is_valid(input):
            return _failure("INVALID_INPUT", "Input does not match the recorded search")

        # Polite by design: one call per interval, reserved before waiting.
        now = time.monotonic()
        wait = max(0.0, self._next_call - now)
        if wait * 1000 >= ctx.deadline_ms:
            return _failure("SITE_RATE_LIMITED", "Too many searches at this site right now", retryable=True)
        self._next_call = max(now, self._next_call) + self._interval
        if wait:
            await asyncio.sleep(wait)
            ctx = ctx.model_copy(update={"deadline_ms": max(1, ctx.deadline_ms - int(wait * 1000))})

        statuses: list[int] = []

        async def note_status(response: httpx.Response) -> None:
            statuses.append(response.status_code)

        def client() -> httpx.AsyncClient:
            return httpx.AsyncClient(
                base_url=self.draft.base_url,
                follow_redirects=False,
                trust_env=False,
                timeout=ctx.deadline_ms / 1000,
                transport=self._transport,
                headers={"Accept": "application/json"}
                | ({"User-Agent": self.draft.user_agent} if self.draft.user_agent else {}),
                event_hooks={"response": [note_status]},
            )

        result = await OpenAPIConnectorAdapter(self._config, client_factory=client).execute(capability, input, ctx)
        status = statuses[-1] if statuses else None
        if status in {401, 403, 429}:
            return _failure("SITE_BLOCKED", "The site refused the search. This does not mean that there are no results", user_action=True)
        if result.status != "success":
            return result
        if status is None or not 200 <= status < 300:
            return _failure("SITE_CHANGED", "The site answered in an unexpected way", user_action=True)
        body = result.data["body"]
        if not isinstance(body, (dict, list)) or not self._answers[capability].is_valid(body):
            return _failure("SITE_CHANGED", "The answer no longer matches the recorded shape", user_action=True)
        return ConnectorResult(
            status="success",
            data={"statusCode": status, "body": body, "evidence": "observed", "source": self.draft.base_url},
        )


def load_site_connector(path: str | Path, **options: Any) -> SiteConnector:
    """Load a reviewed draft in any application that uses UCS as a library."""
    return SiteConnector(SiteConnectorDraft.model_validate_json(Path(path).read_text(encoding="utf-8")), **options)


def load_bundled_site_connector(service_id: str, **options: Any) -> SiteConnector:
    """Load a draft that ships with UCS. It is still off until the application switches it on."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9\-]{1,62}", service_id):
        raise ValueError("unknown bundled site connector")
    path = Path(__file__).parent / "site_drafts" / f"{service_id}.json"
    if not path.is_file():
        raise ValueError("unknown bundled site connector")
    return load_site_connector(path, **options)


async def check_site_registration(
    registration: Registration,
    searches: dict[str, dict[str, Any]],
    ctx: ExecutionContext,
    *,
    evidence_store: EvidenceStore | None = None,
) -> dict[str, str]:
    """Run one live search per capability and promote to `validated` if all pass.

    Never grants trust: approval stays with the existing flow. Stores result
    codes only, not search input or answers.
    """
    if not isinstance(registration.connector, SiteConnector):
        raise ValueError("only site connectors can be checked here")
    if registration.status not in {"generated", "sandboxed"}:
        raise ValueError("only generated or sandboxed connectors can be checked")
    capabilities = registration.manifest.capabilities
    if set(searches) != set(capabilities):
        raise ValueError("give exactly one search for every capability")

    registration.set_status("sandboxed")
    report: dict[str, str] = {}
    for capability in capabilities:
        result = await registration.connector.execute(capability, searches[capability], ctx)
        report[capability] = result.error.code if result.error else "OK"
    if evidence_store is not None:
        evidence_store.append_evidence(
            EvidenceRecord(
                evidenceId=str(uuid4()),
                organizationId=registration.organization_id,
                kind="validation",
                phase="validation",
                requestId=ctx.request_id,
                connectorId=registration.manifest.connector_id,
                payload={
                    "engine": "site-live-check",
                    "results": report,
                    "permission": registration.connector.draft.permission.model_dump(by_alias=True, mode="json"),
                },
            )
        )
    if all(code == "OK" for code in report.values()):
        registration.set_status("validated")
    return report


# --- Command line ------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ucs-site", description="Site connector drafts")
    commands = parser.add_subparsers(dest="command", required=True)
    draft = commands.add_parser("draft", help="turn a browser recording into a draft (no network call)")
    draft.add_argument("har", type=Path)
    draft.add_argument("--service", required=True)
    draft.add_argument("--name", required=True)
    draft.add_argument("--site", required=True, help="address of the site's data calls, such as https://api.example.com")
    draft.add_argument("--permission", required=True, type=Path, help="JSON file with the site's permission")
    draft.add_argument("--read-post", action="append", default=[], metavar="PATH", help="a POST path that only searches")
    draft.add_argument("--template", action="append", default=[], metavar="PATH", help="such as /hotels/{city}")
    draft.add_argument("--user-agent", help="client name, only when the site asks programs to send one")
    draft.add_argument("--out", required=True, type=Path)
    check = commands.add_parser("check", help="run one live search for every capability of a draft")
    check.add_argument("draft", type=Path)
    check.add_argument("--searches", required=True, type=Path, help="JSON: capability to search input")
    args = parser.parse_args(argv)

    try:
        if args.command == "draft":
            if args.har.stat().st_size > MAX_HAR_BYTES:
                raise ValueError("the recording is too large")
            result = draft_from_har(
                json.loads(args.har.read_text(encoding="utf-8-sig")),
                service_id=args.service,
                name=args.name,
                base_url=args.site,
                permission=SitePermission.model_validate_json(args.permission.read_text(encoding="utf-8")),
                read_posts=tuple(args.read_post),
                templates=tuple(args.template),
                user_agent=args.user_agent,
            )
            SiteConnector(result)  # a draft that does not compile is not written
            args.out.write_text(result.model_dump_json(by_alias=True, indent=2), encoding="utf-8")
            for item in result.openapi["paths"].values():
                for operation in item.values():
                    print(operation["summary"], "->", operation["operationId"])
            for warning in result.warnings:
                print("!", warning)
            print("Delete the recording now: it can contain passwords and session cookies.")
            return 0

        registration = Registration(load_site_connector(args.draft), status="generated")
        report = asyncio.run(
            check_site_registration(
                registration,
                json.loads(args.searches.read_text(encoding="utf-8")),
                ExecutionContext(requestId=str(uuid4()), userId="operator", organizationId="operator"),
            )
        )
        for capability, code in report.items():
            print(capability, code)
        return 0 if registration.status == "validated" else 1
    except (OSError, ValueError) as exc:
        print(f"error: {exc.__class__.__name__ if isinstance(exc, json.JSONDecodeError) else exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
