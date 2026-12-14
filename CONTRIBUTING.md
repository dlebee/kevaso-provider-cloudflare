# Contributing

Apache 2.0, with the **Developer Certificate of Origin** (DCO) like [Kevaso core](https://github.com/dlebee/kevaso):
sign off every commit with `git commit -s`. CI rejects commits without it.

- `make vet test lint` before pushing. The Cloudflare API is faked (`cloudflare/fakeapi_test.go`): a
  change that calls a new endpoint adds it there.
- `make mutate` breaks each guard listed in `hack/mutate/mutations.json` in turn (with core's
  `hack/mutate`, which never touches the working tree) and fails unless a test notices every one.
  A new guard gets an entry, and a test if it survives.
- `make e2e` runs on a real Cloudflare zone (free). It needs a token in a file
  (`KEVASO_CLOUDFLARE_TOKEN_FILE`, permission Zone, DNS, Edit) and the zone's name
  (`KEVASO_CLOUDFLARE_ZONE`). It writes only names starting with `kvt-`, refuses (through a guard on
  its HTTP client) any write to another name or to a record that was there before it started,
  deletes every `kvt-` record at the end, failed or not, and checks the zone's other records are
  unchanged. It also gets a certificate from Let's Encrypt's staging environment for a `kvt-` name
  through DNS-01.
