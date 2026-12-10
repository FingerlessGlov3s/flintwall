---
title: "IP database"
description: "The country and AS number databases."
object: "/firewall/ip-database"
generated: true
---

Path: `/firewall/ip-database`

The country and AS number databases. Nothing is shipped, and old versions are destroyed, as MaxMind's terms require.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `provider` | one of none, maxmind, file | `none` | live | Where the country and AS data comes from: none, maxmind (downloaded with your account) or file (MMDB files you provide). Aliases of type geoip and bgp-asn need a database. |
| `country-edition` | one of GeoLite2-Country, GeoIP2-Country | `GeoLite2-Country` | live | Which country database to use. GeoIP2-Country is MaxMind's paid edition and needs a paid licence. |
| `asn-edition` | one of GeoLite2-ASN, none | `GeoLite2-ASN` | live | The AS number database. none leaves out AS lookups, so bgp-asn aliases have no data. |
| `city-edition` | one of none, GeoLite2-City, GeoIP2-City | `none` | live | A city and region in the address details, for display only. Much larger than the others. |
| `account-id` | text, up to 64 characters |  | live | Your MaxMind account id, for provider=maxmind. The CLI's listings show it as (set); get shows it. |
| `license-key` | secret |  | live | Your MaxMind licence key, for provider=maxmind. Write-only: it is never shown again. A secret: shown as a reference, never as its value. |
| `url` | text, up to 1024 characters |  | live | Where to download from, for a private mirror, with {edition} for each edition's name. MaxMind's own address if unset. HTTPS, as it carries the licence key. |
| `allow-http` | yes or no | `false` | live | Allow url to be plain HTTP. The account id and licence key go to it in clear, so this is for a mirror on a path nobody else can read. |
| `file` | text, up to 512 characters |  | live | With provider=file: the path of a country MMDB file on the box. |
| `asn-file` | text, up to 512 characters |  | live | With provider=file: the path of an AS number MMDB file on the box. |
| `city-file` | text, up to 512 characters |  | live | With provider=file: the path of a city MMDB file on the box, for the address details. |
| `match-on` | one of location, registered, represented | `location` | live | Which country an address counts as in: location (where the network is), registered (the country that registered it) or represented (the country whose users it serves). |
| `check-interval` | duration, 1h to 7d | `12h` | live | How often to check whether a newer database exists. The check doesn't count against MaxMind's download limit, and a download happens only if there is a new one. |
| `max-age` | duration, 0s to 365d | `14d` | live | The age at which a database counts as stale and an alarm is raised. The old data stays in use. |
| `max-shrink` | int, 0 to 100 percent | `25` | live | Percent. A new database file with this many fewer networks than the current one is refused, as it's probably damaged, and the current one stays. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | text, up to 256 characters | For each database: off, no-database (none downloaded or loaded yet), ok or stale (older than max-age). |
| `database-date` | text, up to 256 characters | For each database: the date it was built, from the file. |
| `edition` | text, up to 256 characters | For each database: the edition the loaded file is. |
| `last-check` | time | When the downloader last checked for a newer database. |
| `last-download` | time | When a new database was last downloaded. |
| `next-check` | time | When the downloader checks next: check-interval after one that worked, and soon after one that failed, waiting longer after each failure in a row up to an hour. |
| `last-error` | text, up to 256 characters | Why the last check or download failed, including MaxMind's too-many-requests answer (429). Empty when it worked. |
| `networks-v4` | gauge | How many IPv4 networks the country file holds. |
| `networks-v6` | gauge | How many IPv6 networks the country file holds. |
| `prefixes-loaded` | gauge | How many prefixes the geoip and bgp-asn aliases hold in total. |
| `attribution` | text, up to 256 characters | The attribution MaxMind's terms require wherever its data is shown. |
| `memory` | text, up to 256 characters | How each database is held: country and AS read in and locked, city read in and not locked. |

## Actions

### `info` {#action-info}

Look up the country, AS organisation and network of up to 500 addresses, from the local database files. Sends nothing outside.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `addresses` | list of address, at most 500 |  | live | **required** Addresses of either family. |

### `update` {#action-update}

Check for a newer database now and download it, rather than at the next check-interval.

### `delete-data` {#action-delete-data}

Remove every database file from the box. geoip and bgp-asn aliases then have no data until one is downloaded again.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/ip-database` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/firewall/ip-database` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/ip-database` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/firewall/ip-database/status` | Read the live status. |
| `POST` | `/rest/firewall/ip-database/action/info` | Run `info`. |
| `POST` | `/rest/firewall/ip-database/action/update` | Run `update`. |
| `POST` | `/rest/firewall/ip-database/action/delete-data` | Run `delete-data`. |

### Changing a row

`PATCH /rest/firewall/ip-database` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "account-id": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `info` {#rest-action-info}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "addresses": ["2001:db8::1"]
}
```

#### `update` {#rest-action-update}

Takes no arguments: send no body, or `{}`.

#### `delete-data` {#rest-action-delete-data}

Takes no arguments: send no body, or `{}`.

