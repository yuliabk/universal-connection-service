# UCS-23 - Site connector

## Goal

Connect a supplier that has only a website: no public API and no MCP server. A browser recording of one search becomes a reviewed draft, and the draft runs through the existing OpenAPI adapter, policy and audit. Any application that uses UCS can switch it on for the services it needs.

```text
browser recording (HAR)
    -> ucs-site draft     field names and types only, no network call
    -> a person reviews the draft
    -> ucs-site check     one live search per capability
    -> validated
    -> existing approval -> trusted
```

The HAR can come from the browser's developer tools ("Save all as HAR") or from a tool such as Reverse API Engineer. UCS does not depend on either.

## Switch

`UCS_SITE_CONNECTORS` is a comma-separated list of service ids, set separately in each application:

```bash
UCS_SITE_CONNECTORS=shuttles,museum-tickets
```

Unset or empty means that nothing runs. It is read on every call, before any network access.

## Permission

Every draft carries a permission record, and nothing is drafted or called without one:

```json
{
  "basis": "written_permission",
  "reference": "Email from Dana at Shuttles Ltd, 2027-01-10",
  "confirmedBy": "Yulia",
  "confirmedOn": "2027-01-10",
  "expiresOn": "2027-12-31"
}
```

`basis` is `own_site`, `written_permission` or `terms_allow`. Calls stop after `expiresOn`. UCS records what the operator states; it cannot check it. Do not use this for a service whose terms forbid automated access or reverse engineering.

## Use

```bash
pip install -e '.[openapi]'
ucs-site draft site.har --service shuttles --name "Shuttles" --site https://api.shuttles.example \
  --permission permission.json --template '/v1/routes/{city}' --out shuttles.json
UCS_SITE_CONNECTORS=shuttles ucs-site check shuttles.json --searches searches.json
```

`searches.json` holds one search per capability: `{"shuttles.v1_routes_city.read": {"path": {"city": "chania"}}}`.

- `--site` is the address of the data calls, often an `api.` host and not the page address.
- `--read-post /path` allows a POST path that only searches. The operator is responsible for that claim.
- Record two different searches. One sample cannot show which fields are always there.
- Delete the recording afterwards. `*.har` is ignored by git.
- `--user-agent` sends a client name, only when the site asks programs for one. Browser and search-engine names are refused.

In an application:

```python
registration = Registration(load_site_connector("shuttles.json"), status="generated", organization_id=org)
registry.register(registration)
```

## What is kept and what is left out

Kept: paths, parameter names, field names, types. Path parts that look like data become `{value}`. Objects keyed by data, such as an email address, are reduced to "object".

Left out and counted in `skipped`: other hosts, failed or non-JSON answers, writes, paths with words such as book, order, pay, cancel or login, GraphQL, and every call that carried an authorization header, an API key or a token.

A person still has to read the draft: a path word or a field name can itself be personal data.

## Errors

| Code | Meaning |
|---|---|
| `SITE_CONNECTOR_DISABLED` | not switched on in this application |
| `SITE_PERMISSION_EXPIRED` | the permission ended |
| `SITE_BLOCKED` | the site answered 401, 403 or 429. Never read as "no results" |
| `SITE_CHANGED` | redirect, a page instead of data, or a different shape. Record again |
| `SITE_RATE_LIMITED` | more than one call per second from this connector instance |

Successful data is marked `evidence: observed`. The consuming application decides what it means and must not present it as verified.

## Bundled connectors

These ship with UCS and are off like any other:

| Service id | What it reads | Permission |
|---|---|---|
| `tlv-flights` | Ben Gurion arrivals and departures, a few days around now, updated every 15 minutes | data.gov.il dataset `flydata`, license `other-open`. The site's home page shows how programs should call it |

```python
connector = load_bundled_site_connector("tlv-flights")
await connector.execute("tlv-flights.board.read", {"query": {
    "resource_id": "e83f763b-b7d7-479e-b172-ae981ddc6de5",
    "limit": 20,
    "filters": '{"CHOPER": "LY", "CHFLTN": "001"}',
}}, context)
```

`CHSTOL` is the planned time and `CHPTOL` the updated one. The board has no prices or seats. Show the source and the time it was read.

Each bundled permission has an end date, so that someone reads the site's terms again before it is renewed.

## Limits

- Searches that need a login, a cookie or a token are not supported.
- No CAPTCHA solving, proxy rotation or browser disguise.
- The rate limit is per process, not shared between servers.
- Drafts are loaded in process. The HTTP service does not load them by itself or after a restart.
- The shape check catches missing and retyped fields, not a field whose meaning changed.
