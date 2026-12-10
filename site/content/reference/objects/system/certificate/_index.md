---
title: "Certificates"
description: "X.509 certificates and keys: issued by the box's own CA, self-signed, from an ACME CA, imported, or signed elsewhere from a request made here."
object: "/system/certificate"
generated: true
---

Path: `/system/certificate`

X.509 certificates and keys: issued by the box's own CA, self-signed, from an ACME CA, imported, or signed elsewhere from a request made here. A trusted row is a CA that peers are checked against.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** What services and other settings call it. |
| `source` | one of local-ca, self-signed, acme, imported, csr | `local-ca` | live | Where the certificate comes from. local-ca, self-signed and acme are made and renewed by the core; imported and csr hold what's given. |
| `common-name` | text, up to 64 characters |  | live | The subject's common name. With none, the first name in subject-alt-name. |
| `subject-alt-name` | list of text, up to 253 characters, no repeats, at most 100 |  | live | DNS names, wildcards, addresses and email addresses the certificate is for. |
| `organization` | text, up to 64 characters |  | live | The subject's organisation. |
| `unit` | text, up to 64 characters |  | live | The subject's organisational unit. |
| `locality` | text, up to 64 characters |  | live | The subject's locality. |
| `state` | text, up to 64 characters |  | live | The subject's state or province. |
| `country` | text, up to 2 characters |  | live | The subject's country. |
| `key-type` | one of ec, ed25519, rsa | `ec` | live | The type of key to make: ec, ed25519 or rsa. Used for local-ca, self-signed, acme and csr rows; an imported row keeps its own key. |
| `key-size` | one of auto, prime256v1, secp384r1, secp521r1, 2048, 3072, 4096 | `auto` | live | prime256v1, secp384r1 or secp521r1 for ec, 2048, 3072 or 4096 for rsa. auto is prime256v1, or 2048. |
| `days-valid` | int, 1 to 3650 | `397` | live | The lifetime of a certificate made here. Browsers take at most 825 days from a CA a user added, and 398 from a public one. Applies when `source` is `local-ca` or `self-signed`. |
| `key-usage` | list of one of digital-signature, key-encipherment, key-agreement, tls-server, tls-client, no repeats, at most 5 | `["digital-signature","tls-server"]` | live | What the key may be used for. key-encipherment applies to RSA keys only, and key-agreement to EC ones. |
| `renew-before` | duration, 1h to 3650d, or one of auto | `auto` | live | How long before the end it's renewed. auto is once two thirds of its lifetime have gone. For acme, the CA's renewal information comes first. Applies when `source` is `local-ca` or `self-signed` or `acme`. |
| `trusted` | yes or no | `false` | live | A CA that peers' certificates are checked against, such as an NTS server's or a syslog server's. |
| `certificate` | text, up to 131072 characters |  | live | The certificate and its chain, as PEM. For csr, the signed certificate, given with import-signed. Applies when `source` is `imported` or `csr`. |
| `private-key` | secret |  | live | The key, write-only. For csr it's made here by create-csr. A trusted CA needs none. A secret: shown as a reference, never as its value. Applies when `source` is `imported` or `csr`. |
| `expiry-warning` | list of duration, 1h to 3650d, no repeats, at most 8 | `["30d","7d","1d"]` | live | When the certificate-expiring alarm is raised, before the end. Each later value raises its severity again, up to critical at the last, so an acknowledged alarm is heard again. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### ACME {#group-acme}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `acme-account` | reference to `/system/certificate/acme-account` |  | live | The ACME account the certificate is ordered with. Applies when `source` is `acme`. |
| `acme-challenge` | one of http-01, dns-01 | `dns-01` | live | How each name is proved. http-01 opens port 80 to acme-http-zones while the CA checks, and dns-01 writes a TXT record by dynamic update. Applies when `source` is `acme`. |
| `acme-http-zones` | list of reference to `/firewall/zone`, no repeats, at most 64 |  | live | The zones the CA's checks come from, given port 80 to the box only while a challenge is open. Applies when `acme-challenge` is `http-01`. |
| `acme-dns-update` | reference to `/system/certificate/dns-update` |  | live | The dynamic update server that takes the challenge's TXT records. Applies when `acme-challenge` is `dns-01`. |
| `acme-profile` | text, up to 64 characters |  | live | A profile the CA offers, such as a short-lived one. Empty is the CA's default. Applies when `source` is `acme`. |
| `acme-preferred-chain` | text, up to 256 characters |  | live | The common name of the root a chain should end at, when the CA offers more than one. Empty takes the CA's default. Applies when `source` is `acme`. |
| `acme-reuse-key` | yes or no | `false` | live | Keep the key across renewals, for a peer that pins it. Otherwise each order has a new key. Applies when `source` is `acme`. |
| `acme-renewal-info` | yes or no | `true` | live | Renew when the CA's renewal information says to (RFC 9773), when it offers it, rather than by renew-before alone. Applies when `source` is `acme`. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | ok, waiting, issuing, failed, expired, revoked or no-certificate, and why. |
| `fingerprint` | text, up to 131072 characters | SHA-256 of the certificate. |
| `serial-number` | text, up to 131072 characters | As the issuer gave it. |
| `subject` | text, up to 131072 characters | The subject's distinguished name. |
| `issuer` | text, up to 131072 characters | The issuer's distinguished name. |
| `names` | list of text, up to 1024 characters | The subject alternative names it holds. |
| `invalid-before` | text, up to 131072 characters | When it starts, UTC. |
| `invalid-after` | text, up to 131072 characters | When it ends, UTC. |
| `expires-after` | timespan | Time left. |
| `expired` | text, up to 131072 characters | yes once it has ended. |
| `key-type` | text, up to 131072 characters | The key's type and size. |
| `private-key` | text, up to 131072 characters | is-set, or not-set. |
| `authority` | text, up to 131072 characters | yes for a CA. |
| `akid` | text, up to 131072 characters | Authority key identifier. |
| `skid` | text, up to 131072 characters | Subject key identifier. |
| `chain-length` | text, up to 131072 characters | Certificates held, the leaf first. |
| `chain-expires-after` | text, up to 131072 characters | Time left on the certificate of the chain that ends first. |
| `chain-complete` | text, up to 131072 characters | yes when the chain ends at a root it holds or a trusted row. |
| `in-use-by` | list of text, up to 1024 characters | What uses it, and whether a new one is picked up live or with a restart. |
| `csr` | text, up to 131072 characters | For csr, the request to send to a CA, as PEM. |
| `last-issued` | time | When the core last made or received it. |
| `next-renewal` | text, up to 131072 characters | When it will be renewed. |
| `renewal-from` | text, up to 131072 characters | What decided next-renewal: renewal-info, renew-before, or none. |
| `acme-status` | text, up to 131072 characters | idle, ordering, challenge, finalizing, rate-limited, failed or revoked. |
| `acme-order-url` | text, up to 131072 characters | The URL of the last order at the CA. |
| `acme-last-attempt` | text, up to 131072 characters | When an order was last tried. |
| `acme-last-result` | text, up to 131072 characters | How the last order ended, such as issued or failed. |
| `acme-last-error` | text, up to 131072 characters | The CA's problem type and detail, or the local reason. |
| `acme-challenge-used` | text, up to 131072 characters | The challenge each name was last proved by. |
| `acme-retry-after` | text, up to 131072 characters | With a failure or the CA's rate limit, when it's tried again. |
| `acme-failures` | text, up to 131072 characters | Orders that failed in a row. |
| `acme-renewal-window` | text, up to 131072 characters | The CA's suggested renewal window. |
| `acme-renewal-explanation` | text, up to 131072 characters | The CA's explanation URL, when it gives one. |
| `revoked` | text, up to 131072 characters | yes, with the reason, once revoked. |

## Actions

### `import` {#action-import}

Stage a row from a certificate and key: PEM, DER, or PKCS#12 in base64, with the passphrase of an encrypted key or bundle.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | The candidate to stage the row in. The CLI fills in the one it has open; empty makes a new one, which the result names. |
| `name` | text, up to 64 characters |  | live | **required** The new row's name. |
| `certificate` | text, up to 131072 characters |  | live | The certificate and its chain, as PEM or base64 DER. Not used with pkcs12. |
| `private-key` | text, up to 65536 characters |  | live | The private key, as PEM or base64 DER. Not needed for a trusted CA. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `pkcs12` | text, up to 262144 characters |  | live | A PKCS#12 bundle in base64, holding the certificate, chain and key, in place of certificate and private-key. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `passphrase` | text, up to 1024 characters |  | live | The passphrase of an encrypted key or bundle. Not stored. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `trusted` | yes or no |  | live | Make the row a trusted CA that peers are checked against. |

### `create-csr` {#action-create-csr}

Stage a csr row with a new key, made here. Its request is in status, to send to a CA, and the signed certificate comes back with import-signed.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | The candidate to stage the row in. The CLI fills in the one it has open; empty makes a new one, which the result names. |
| `name` | text, up to 64 characters |  | live | **required** The new row's name. |
| `common-name` | text, up to 64 characters |  | live | The request's subject common name. |
| `subject-alt-name` | list of text, up to 253 characters, at most 100 |  | live | DNS names, addresses and email addresses the request asks for. |
| `key-type` | one of ec, ed25519, rsa |  | live | The new key's type: ec, ed25519 or rsa. |
| `key-size` | one of auto, prime256v1, secp384r1, secp521r1, 2048, 3072, 4096 |  | live | The new key's size. auto picks one for the type. |

### `import-signed` {#action-import-signed}

Stage the signed certificate for a csr row. It must be for that row's key.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | The candidate holding the csr row. The CLI fills in the one it has open; empty makes a new one, which the result names. |
| `certificate` | text, up to 131072 characters |  | live | **required** The signed certificate and its chain, as PEM. |

### `export` {#action-export}

The certificate and chain as PEM. With a passphrase, the key too, encrypted under it, which needs backup-secrets.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `passphrase` | text, up to 1024 characters |  | live | Include the private key, encrypted under this passphrase. Empty exports no key. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |

### `renew` {#action-renew}

Make or order a new certificate now.

### `revoke` {#action-revoke}

Ask the ACME CA to revoke the certificate. A new one is ordered at once.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `reason` | one of unspecified, key-compromise, superseded, cessation-of-operation |  | live | The reason code sent to the CA. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/certificate` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/certificate` | Stage a new row. |
| `GET` | `/rest/system/certificate/{selector}` | Read one row. |
| `PATCH` | `/rest/system/certificate/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/certificate/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/certificate/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/certificate/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/system/certificate/{selector}/action/import` | Run `import`. |
| `POST` | `/rest/system/certificate/{selector}/action/create-csr` | Run `create-csr`. |
| `POST` | `/rest/system/certificate/{selector}/action/import-signed` | Run `import-signed`. |
| `POST` | `/rest/system/certificate/{selector}/action/export` | Run `export`. |
| `POST` | `/rest/system/certificate/{selector}/action/renew` | Run `renew`. |
| `POST` | `/rest/system/certificate/{selector}/action/revoke` | Run `revoke`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/certificate/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/certificate/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/certificate` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/certificate/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "common-name": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `import` {#rest-action-import}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example"
}
```

#### `create-csr` {#rest-action-create-csr}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example"
}
```

#### `import-signed` {#rest-action-import-signed}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "certificate": "example"
}
```

#### `export` {#rest-action-export}

Every argument is optional; one is shown.

```json
{
  "passphrase": "example"
}
```

#### `renew` {#rest-action-renew}

Takes no arguments: send no body, or `{}`.

#### `revoke` {#rest-action-revoke}

Every argument is optional; one is shown.

```json
{
  "reason": "unspecified"
}
```

