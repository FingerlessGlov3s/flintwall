---
title: "DNS records"
description: "Local records unbound answers itself, and names it answers for with NXDOMAIN, no data, a null address or REFUSED."
object: "/ip/dns/static"
generated: true
---

Path: `/ip/dns/static`

Local records unbound answers itself, and names it answers for with NXDOMAIN, no data, a null address or REFUSED.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the row, but leave it out of unbound's config. |
| `name` | text, up to 253 characters |  | live | **required** The record's owner name. |
| `type` | one of A, AAAA, CNAME, PTR, TXT, MX, SRV, NS, HTTPS, SVCB, CAA, SSHFP, TLSA, NAPTR, nxdomain, nodata, null, refuse | `A` | live | A record type, or nxdomain, nodata, null or refuse, which answer that way for the name, or with match-subdomain for everything under it. |
| `address` | address |  | live | For A and AAAA. |
| `address-alias` | text, up to 32 characters |  | live | For AAAA, in place of address: a dynamic-ipv6-host alias, answered with one record for each address it holds, read from the interface's addresses as the kernel has them, as the firewall's alias reads them: an address a router advertisement gave the interface counts, an IPv4 or link-local one does not. It follows a prefix change with no commit. |
| `cname` | text, up to 253 characters |  | live | For CNAME. |
| `ptrdname` | text, up to 253 characters |  | live | For PTR. |
| `text` | text, up to 4000 characters |  | live | For TXT. Split into 255-byte strings. |
| `mx-preference` | int, 0 to 65535 | `0` | live | For MX: lower is tried first. |
| `mx-exchange` | text, up to 253 characters |  | live | For MX. |
| `srv-priority` | int, 0 to 65535 | `0` | live | For SRV: lower is tried first. |
| `srv-weight` | int, 0 to 65535 | `0` | live | For SRV: shares among one priority. |
| `srv-port` | int, 0 to 65535 | `0` | live | For SRV: the service's port. |
| `srv-target` | text, up to 253 characters |  | live | For SRV. |
| `ns` | text, up to 253 characters |  | live | For NS. |
| `data` | text, up to 4000 characters |  | live | For HTTPS, SVCB, CAA, SSHFP, TLSA and NAPTR: the record's data in zone file form. unbound-checkconf reads it at commit. |
| `add-ptr` | yes or no | `false` | live | Also answer the reverse name, for A and AAAA. |
| `ttl` | duration, 0s to 365d | `1d` | live | How long clients may cache it. |
| `match-subdomain` | yes or no | `false` | live | Answer for every name under this one too. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `effective` | yes or no | unbound answers it now, from list_local_data or list_local_zones. |
| `covering-zone` | text, up to 256 characters | The local zone that holds it, and its type. |
| `lines` | list of text, up to 256 characters, at most 65536 | What it becomes in unbound's config. |
| `reason` | text, up to 256 characters | Why a record that should answer does not: an address-alias record whose alias is missing, disabled or holds no address, so the name is asked upstream. Empty while it answers. |
| `shadows-leases` | list of text, up to 256 characters, at most 65536 | Lease names this record hides or refuses, as name and address. |

## Actions

### `export` {#action-export}

Every record as CSV, a header of field names and a row each.

### `import` {#action-import}

Records from CSV, as export writes it, into a candidate.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `csv` | text, up to 1048576 characters |  | live | **required** A header of field names, and a row each. |
| `candidate` | text, up to 64 characters |  | live | **required** The candidate to add them to. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-DNS-5` | A type's data is missing, or an A or AAAA address of the other family. |
| `E-DNS-6` | `add-ptr=yes` on a type other than A or AAAA. |
| `E-DNS-7` | `type=PTR` where `name` is not under `in-addr.arpa` or `ip6.arpa`. |
| `E-DNS-10` | A CNAME shares a name with any other record. |
| `E-DNS-14` | A block type without `match-subdomain=yes`. |
| `E-DNS-15` | `text` or `data` with a single quote or a line break. |
| `E-DNS-34` | address-alias is for an AAAA record: ... |
| `E-DNS-35` | there's no dynamic-ipv6-host alias called {alias}: the record has no addresses to answer with |
| `W-DNS-4` | A record name is inside a `/ip/dns/forward` zone. The local data answers first. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dns/static` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dns/static` | Stage a new row. |
| `GET` | `/rest/ip/dns/static/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dns/static/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dns/static/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dns/static/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/dns/static/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/dns/static/{selector}/action/export` | Run `export`. |
| `POST` | `/rest/ip/dns/static/{selector}/action/import` | Run `import`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dns/static/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/ip/dns/static` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "host.example.com",
  "address": "192.0.2.53"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dns/static/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "text": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `export` {#rest-action-export}

Takes no arguments: send no body, or `{}`.

#### `import` {#rest-action-import}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "csv": "example",
  "candidate": "example"
}
```

