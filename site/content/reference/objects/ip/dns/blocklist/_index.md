---
title: "DNS blocklists"
description: "Feeds of names to block, in hosts, domain-list or RPZ format, fetched like alias feeds: the last good list is kept, a failure raises an alarm, and a list that shrinks too far is refused."
object: "/ip/dns/blocklist"
generated: true
---

Path: `/ip/dns/blocklist`

Feeds of names to block, in hosts, domain-list or RPZ format, fetched like alias feeds: the last good list is kept, a failure raises an alarm, and a list that shrinks too far is refused. /ip/dns blocklist-allow names exceptions.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 40 characters |  | live | **required** The feed's name, and its RPZ zone's, which unbound's log names on each hit with log=yes. |
| `action` | one of nxdomain, nodata, null, as-feed | `nxdomain` | live | The answer for a blocked name: NXDOMAIN, no data, 0.0.0.0 and ::, or, for an RPZ feed, what each of its records says. |
| `include-subdomains` | yes or no | `true` | live | Block what's under each name too, as the feeds mean. |
| `log` | yes or no | `false` | live | rpz-log: each hit is logged, naming this feed, the client and the name. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Feed {#group-feed}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `url` | text, up to 1024 characters |  | live | **required** Where the feed is fetched from. HTTPS, unless allow-http is set. |
| `format` | one of hosts, domains, rpz | `hosts` | live | hosts: address and names per line, as a hosts file. domains: one name per line, \|\| and ^ allowed around it. rpz: an RPZ zone, of which the QNAME triggers are taken. |
| `refresh-interval` | duration, 5m to 30d | `1d` | live | How often it's fetched. A failure retries after a minute. |
| `max-entries` | int, 1 to 5000000 | `1000000` | live | A larger list is refused, and the last good one stays. |
| `max-shrink` | int, 0 to 100 percent | `50` | live | Percent. A list with this many fewer names than the last good one is refused, as it's probably damaged. |
| `allow-http` | yes or no | `false` | live | Allow a feed over plain HTTP. |
| `url-auth` | secret |  | live | Write-only. Sent as the feed's Authorization header, as written, such as Bearer and a token. Not sent on to another host a redirect names. A secret: shown as a reference, never as its value. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | ok, waiting for its first fetch, or failed with the last good list in use. |
| `entries` | gauge | Names in the list now. |
| `loaded-serial` | text, up to 256 characters | The zone's serial unbound has loaded, from list_auth_zones, against the one written. |
| `last-fetch` | time | When it was last fetched. |
| `last-success` | time | When a fetch last gave a list that was taken. |
| `next-fetch` | text, up to 256 characters | When it's fetched next. |
| `last-error` | text, up to 256 characters | Why the last fetch wasn't taken. |
| `skipped-lines` | counter | Lines of the last list taken that held no name or no valid record, or were too long. |
| `zone-dropped-lines` | counter | Lines of the list left out of the zone file unbound reads, because a name or record failed the check made again as the file was written. |

## Actions

### `fetch-now` {#action-fetch-now}

Fetch the feed now, rather than at next-fetch.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-DNS-19` | A feed over `http://` without `allow-http`. |
| `E-DNS-20` | `action=as-feed` on a feed that isn't `format=rpz`. |
| `E-DNS-21` | Two enabled feeds with one URL. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dns/blocklist` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dns/blocklist` | Stage a new row. |
| `GET` | `/rest/ip/dns/blocklist/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dns/blocklist/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dns/blocklist/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dns/blocklist/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/dns/blocklist/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/dns/blocklist/{selector}/action/fetch-now` | Run `fetch-now`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dns/blocklist/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/ip/dns/blocklist/ads`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ip/dns/blocklist` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "ads",
  "url": "https://feeds.example.net/hosts.txt"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dns/blocklist/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `fetch-now` {#rest-action-fetch-now}

Takes no arguments: send no body, or `{}`.

