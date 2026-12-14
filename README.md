# kevaso-provider-cloudflare

The [Kevaso](https://github.com/dlebee/kevaso) provider for Cloudflare DNS. One binary, the
controller side of one `Provider` ([provider.yaml](provider.yaml)), which kevasod runs as a hardened
systemd unit:

| Side | Runs on | Drivers | Does | Holds |
|---|---|---|---|---|
| controller | one worker (`placement: {on: workers}`) | KDI | calls the Cloudflare API for kevasod | the API token (the Provider's secret, key `token`) |

There is no node side, and it brings no machines, volumes or load balancers: DNS only.

What it serves:

| | Name | What you get |
|---|---|---|
| DNS | `cloudflare` | Records in the Cloudflare zones the token can edit: for DNSRecords (A and AAAA from a service's or an Ingress's outside address, TXT, CNAME), for an IngressClass's host names, and for ACME DNS-01 |

Every record it writes is **DNS only** (`proxied: false`, the grey cloud): a name resolves to the
address Kevaso publishes, never to Cloudflare's proxy. A record someone switched to proxied is
switched back the next time Kevaso writes it. There is no option for the proxy in this version.

## Ownership

Beside each name it writes, the provider keeps a TXT record `_kevaso-owner.NAME` holding the owner
(the cluster and namespace, or the cluster's ACME solver), as the Linode provider does. It never
changes or deletes:

- a name whose owner record names someone else (another cluster or namespace);
- a name that has A, AAAA, TXT or CNAME records but no owner record: records made outside Kevaso.

Both are refused, and the DNSRecord says `OwnedElsewhere`. Deleting a DNSRecord deletes its records
and, once no A, AAAA, TXT or CNAME record is left at the name, the owner record.

Values are compared by what they mean: an address in any spelling, a host name in any case with or
without its final dot, a TXT record's text (written quoted, split into 255-byte strings when
longer). A changed value is written over the old record in place, so the name is never without
one. A TTL of 0 is Cloudflare's automatic TTL; below 60 seconds it is 60, the shortest Cloudflare
takes outside its Enterprise plan.

The zone is the most specific one the token can see that holds the name: `a.shop.example.com`
goes in `shop.example.com` if the token sees that zone, else in `example.com`.

## The token

A Cloudflare API token (not the global API key) with one permission: **Zone, DNS, Edit**, on the
zones Kevaso may write to (the dashboard's "Edit zone DNS" template). It lists those zones and
reads, writes and deletes their records; it can't change any other setting.

## Install

Put the token in a Secret of `kevaso-system`, then apply the Provider:

```bash
kvo create secret cloudflare -n kevaso-system --from-file token=FILE
make provider BASE_URL=https://HOST/PATH   # bin/provider.yaml, with the binaries' sha256s; serve bin/ at BASE_URL
kvo apply -f bin/provider.yaml
```

Then name the provider `cloudflare` where a DNS provider is asked for: a DNSRecord's `spec.provider`, an
IngressClass's `spec.dns.provider`, or an ACME issuer's `dns01` solver. Its `spec.config` takes no keys
yet: an unknown key is refused. The user guide is
[dlebee.github.io/kevaso-docs/providers/cloudflare](https://dlebee.github.io/kevaso-docs/providers/cloudflare/).

## Build

```bash
make build      # bin/kevaso-provider-cloudflare-linux-amd64 and -arm64
```

## Test

```bash
make test lint mutate
```

The e2e runs on a real Cloudflare zone (free; it writes only `kvt-` names and deletes them all):

```bash
KEVASO_CLOUDFLARE_TOKEN_FILE=~/cloudflare-token.txt KEVASO_CLOUDFLARE_ZONE=example.com make e2e
```
