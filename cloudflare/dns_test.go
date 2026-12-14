package cloudflare

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/drivertest"
	"kevaso.com/core/sdk/kdi"
)

var ctx = context.Background()

const owner = "kevaso:c/ns/shop"

func zones(f *fakeAPI) {
	f.zones = []Zone{{ID: "z1", Name: "example.com"}, {ID: "z2", Name: "shop.example.com"}, {ID: "z3", Name: "example.org"}}
}

// A record set's life: made in the most specific zone with its owner record, unproxied; a new
// value takes the old record's place; asking again changes nothing; more values, fewer values, a
// new TTL; deleted with its owner record; deleted again is NotFound.
func TestRecordLife(t *testing.T) {
	f, p := newFakeAPI(t)
	zones(f)
	f.add("z1", "A", "www.example.com", "198.51.100.1")
	r := kdi.Record{Provider: DNSName, Name: "API.shop.example.com.", Type: "A", Values: []string{"203.0.113.9"}, TTL: 120, Owner: owner}
	if err := p.EnsureRecord(ctx, r); err != nil {
		t.Fatal(err)
	}
	if got := f.dump("z2"); got != `A api.shop.example.com 203.0.113.9 120; TXT _kevaso-owner.api.shop.example.com "kevaso:c/ns/shop" 300` {
		t.Fatalf("shop.example.com: %s", got)
	}
	if got := f.dump("z1"); got != "A www.example.com 198.51.100.1 1" {
		t.Fatalf("example.com changed: %s", got)
	}
	for _, x := range f.records["z2"] {
		if x.Type == "A" && (x.Proxied == nil || *x.Proxied) {
			t.Fatalf("proxied: %+v", x)
		}
	}

	// Another value: the record takes it in place (no moment without an A record).
	id := f.records["z2"][1].ID
	r.Values = []string{"203.0.113.10"}
	n := f.mark()
	if err := p.EnsureRecord(ctx, r); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(n); len(w) != 1 || w[0] != "PATCH /zones/z2/dns_records/"+id {
		t.Fatalf("a new value: %v", w)
	}
	n = f.mark()
	if err := p.EnsureRecord(ctx, r); err != nil || len(f.writes(n)) != 0 {
		t.Fatalf("idempotent: %v %v", err, f.writes(n))
	}

	// Two values, then one again (the other goes); a new TTL on the one kept.
	r.Values = []string{"203.0.113.10", "203.0.113.11"}
	if err := p.EnsureRecord(ctx, r); err != nil {
		t.Fatal(err)
	}
	if got := f.dump("z2"); !strings.Contains(got, "A api.shop.example.com 203.0.113.10 120; A api.shop.example.com 203.0.113.11 120") {
		t.Fatalf("two values: %s", got)
	}
	r.Values, r.TTL = []string{"203.0.113.11"}, 600
	if err := p.EnsureRecord(ctx, r); err != nil {
		t.Fatal(err)
	}
	if got := f.dump("z2"); got != `A api.shop.example.com 203.0.113.11 600; TXT _kevaso-owner.api.shop.example.com "kevaso:c/ns/shop" 300` {
		t.Fatalf("one value, TTL 600: %s", got)
	}

	// Someone turned the proxy on: it's turned off again.
	for i := range f.records["z2"] {
		if f.records["z2"][i].Type == "A" {
			yes := true
			f.records["z2"][i].Proxied = &yes
		}
	}
	if err := p.EnsureRecord(ctx, r); err != nil || strings.Contains(f.dump("z2"), "proxied") {
		t.Fatalf("proxy left on: %v %s", err, f.dump("z2"))
	}

	// A type the name doesn't have: NotFound, and nothing changes.
	before, n := f.dump("z2"), f.mark()
	if err := p.DeleteRecord(ctx, kdi.Record{Name: r.Name, Type: "AAAA", Owner: owner}); !errors.Is(err, driver.ErrNotFound) || f.dump("z2") != before || len(f.writes(n)) != 0 {
		t.Fatalf("delete a type not there: %v %v", err, f.writes(n))
	}
	if err := p.DeleteRecord(ctx, r); err != nil {
		t.Fatal(err)
	}
	if got := f.dump("z2"); got != "" {
		t.Fatalf("left behind: %s", got)
	}
	if err := p.DeleteRecord(ctx, r); !errors.Is(err, driver.ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
}

// A name made outside Kevaso, or someone else's, is refused (Conflict) and never written to:
// not by EnsureRecord of the same type or another, not by DeleteRecord.
func TestForeignNamesRefused(t *testing.T) {
	f, p := newFakeAPI(t)
	zones(f)
	f.add("z1", "A", "www.example.com", "198.51.100.1")
	f.add("z1", "TXT", "verify.example.com", `"site-verification=abc"`)
	before := f.dump("z1")
	n := f.mark()
	for _, r := range []kdi.Record{
		{Name: "www.example.com", Type: "A", Values: []string{"203.0.113.9"}, Owner: owner},
		{Name: "www.example.com", Type: "AAAA", Values: []string{"2001:db8::9"}, Owner: owner},
		{Name: "www.example.com", Type: "CNAME", Values: []string{"elsewhere.example.net"}, Owner: owner},
		{Name: "verify.example.com", Type: "TXT", Values: []string{"mine"}, Owner: owner},
		{Name: "verify.example.com", Type: "A", Values: []string{"203.0.113.9"}, Owner: owner},
	} {
		if err := p.EnsureRecord(ctx, r); !errors.Is(err, driver.ErrConflict) {
			t.Errorf("ensure %s %s: %v", r.Name, r.Type, err)
		}
		if err := p.DeleteRecord(ctx, r); !errors.Is(err, driver.ErrNotFound) {
			t.Errorf("delete %s %s: %v (no owner record: nothing of ours)", r.Name, r.Type, err)
		}
	}
	if w := f.writes(n); len(w) != 0 || f.dump("z1") != before {
		t.Fatalf("wrote to names not ours: %v\n%s", w, f.dump("z1"))
	}

	// Another cluster's (or namespace's) name.
	mine := kdi.Record{Name: "app.example.com", Type: "A", Values: []string{"203.0.113.9"}, Owner: owner}
	if err := p.EnsureRecord(ctx, mine); err != nil {
		t.Fatal(err)
	}
	before = f.dump("z1")
	n = f.mark()
	other := mine
	other.Owner, other.Values = "kevaso:other/ns/x", []string{"192.0.2.1"}
	if err := p.EnsureRecord(ctx, other); !errors.Is(err, driver.ErrConflict) || !strings.Contains(err.Error(), owner) {
		t.Fatalf("another owner: %v", err)
	}
	other.Type = "TXT"
	if err := p.EnsureRecord(ctx, other); !errors.Is(err, driver.ErrConflict) {
		t.Fatalf("another owner, another type: %v", err)
	}
	if err := p.DeleteRecord(ctx, other); !errors.Is(err, driver.ErrConflict) {
		t.Fatalf("another owner deletes: %v", err)
	}
	other.Type = "A"
	if err := p.DeleteRecord(ctx, other); !errors.Is(err, driver.ErrConflict) {
		t.Fatalf("another owner deletes: %v", err)
	}
	if w := f.writes(n); len(w) != 0 || f.dump("z1") != before {
		t.Fatalf("wrote to another owner's name: %v", w)
	}

	// Two owner records, one of them another's: not ours.
	f.add("z1", "TXT", "_kevaso-owner.app.example.com", `"kevaso:other/ns/x"`)
	if err := p.EnsureRecord(ctx, mine); !errors.Is(err, driver.ErrConflict) {
		t.Fatalf("a second owner record: %v", err)
	}
	if err := p.DeleteRecord(ctx, mine); !errors.Is(err, driver.ErrConflict) {
		t.Fatalf("a second owner record, delete: %v", err)
	}
}

// Hard rule: a record whose name lacks our _kevaso-owner marking is never updated or deleted,
// whatever is asked: every type, ensure and delete, with values that match what is there and
// values that don't, under any owner. (The fake also checks this after every test.)
func TestNeverWritesUnmarkedRecords(t *testing.T) {
	f, p := newFakeAPI(t)
	zones(f)
	foreign := map[string][2]string{ // name → type, content
		"www.example.com":    {"A", "198.51.100.1"},
		"v6.example.com":     {"AAAA", "2001:db8::1"},
		"verify.example.com": {"TXT", `"site-verification=abc"`},
		"cdn.example.com":    {"CNAME", "cdn.example.net"},
		"example.com":        {"TXT", `"v=spf1 -all"`},
	}
	for n, tc := range foreign {
		f.add("z1", tc[0], n, tc[1])
	}
	before, n := f.dump("z1"), f.mark()
	for name, tc := range foreign {
		for _, typ := range Types {
			for _, vals := range [][]string{{DecodeTXT(tc[1])}, {"203.0.113.77"}, nil} {
				for _, o := range []string{owner, "kevaso:other/ns/x"} {
					r := kdi.Record{Provider: DNSName, Name: name, Type: typ, Values: vals, Owner: o}
					_ = p.EnsureRecord(ctx, r)
					if err := p.DeleteRecord(ctx, r); !errors.Is(err, driver.ErrNotFound) {
						t.Errorf("delete %s %s: %v (no owner record: nothing of ours)", name, typ, err)
					}
				}
			}
		}
	}
	if w := f.writes(n); len(w) != 0 || f.dump("z1") != before {
		t.Fatalf("wrote to records without our marking: %v\n%s", w, f.dump("z1"))
	}
}

// Every record type it writes, at its own name and one beside another: values in their
// canonical form, TXT quoted (and long ones split), a CNAME without its trailing dot.
func TestTypes(t *testing.T) {
	f, p := newFakeAPI(t)
	zones(f)
	long := strings.Repeat("x", 300)
	recs := []kdi.Record{
		{Name: "app.example.com", Type: "A", Values: []string{"203.0.113.9"}, TTL: 300, Owner: owner},
		{Name: "app.example.com", Type: "AAAA", Values: []string{"2001:DB8:0:0::9"}, TTL: 300, Owner: owner},
		{Name: "app.example.com", Type: "TXT", Values: []string{`say "hi"\now`, long}, TTL: 300, Owner: owner},
		{Name: "www.example.com", Type: "CNAME", Values: []string{"App.example.com."}, TTL: 300, Owner: owner},
		{Name: "example.com", Type: "TXT", Values: []string{"v=spf1 -all"}, Owner: owner},
	}
	for _, r := range recs {
		if err := p.EnsureRecord(ctx, r); err != nil {
			t.Fatalf("%s %s: %v", r.Name, r.Type, err)
		}
	}
	got := f.dump("z1")
	for _, want := range []string{
		"A app.example.com 203.0.113.9 300",
		"AAAA app.example.com 2001:db8::9 300",
		`TXT app.example.com "say \"hi\"\\now" 300`,
		`TXT app.example.com "` + long[:255] + `" "` + long[255:] + `" 300`,
		"CNAME www.example.com app.example.com 300",
		`TXT example.com "v=spf1 -all" 1`,
		`TXT _kevaso-owner.example.com "kevaso:c/ns/shop" 300`,
		`TXT _kevaso-owner.app.example.com "kevaso:c/ns/shop" 300`,
		`TXT _kevaso-owner.www.example.com "kevaso:c/ns/shop" 300`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in\n%s", want, got)
		}
	}
	if strings.Count(got, "_kevaso-owner.app.example.com") != 1 {
		t.Errorf("one owner record per name: %s", got)
	}
	// All already so: nothing written (the address written another way, the CNAME's dot).
	n := f.mark()
	for _, r := range recs {
		if err := p.EnsureRecord(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if w := f.writes(n); len(w) != 0 {
		t.Fatalf("not idempotent: %v", w)
	}
	// A CNAME's new target takes its place.
	recs[3].Values = []string{"other.example.net"}
	if err := p.EnsureRecord(ctx, recs[3]); err != nil || !strings.Contains(f.dump("z1"), "CNAME www.example.com other.example.net 300") {
		t.Fatalf("new target: %v %s", err, f.dump("z1"))
	}

	// The owner record stays while a type is left at the name, and goes with the last.
	for i, r := range recs[:3] {
		if err := p.DeleteRecord(ctx, r); err != nil {
			t.Fatal(err)
		}
		has := strings.Contains(f.dump("z1"), "_kevaso-owner.app.example.com")
		if has != (i < 2) {
			t.Fatalf("after deleting %s: owner record there %v\n%s", r.Type, has, f.dump("z1"))
		}
	}
	for _, r := range recs[3:] {
		if err := p.DeleteRecord(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.dump("z1"); got != "" {
		t.Fatalf("left behind: %s", got)
	}
}

// ACME DNS-01 as core's solver does it: a TXT at _acme-challenge.HOST with TTL 60 and the
// cluster's acme owner, replaced by the next challenge's value, deleted without values.
func TestDNS01(t *testing.T) {
	f, p := newFakeAPI(t)
	zones(f)
	f.add("z1", "A", "www.example.com", "198.51.100.1") // the host itself needn't be ours
	ch := kdi.Record{Provider: DNSName, Name: "_acme-challenge.www.example.com", Type: "TXT", Values: []string{"dGVzdA-_x"}, TTL: 60, Owner: "kevaso:c/acme"}
	if err := p.EnsureRecord(ctx, ch); err != nil {
		t.Fatal(err)
	}
	if got := f.dump("z1"); !strings.Contains(got, `TXT _acme-challenge.www.example.com "dGVzdA-_x" 60`) ||
		!strings.Contains(got, `TXT _kevaso-owner._acme-challenge.www.example.com "kevaso:c/acme" 300`) {
		t.Fatalf("challenge: %s", got)
	}
	ch.Values = []string{"next"}
	if err := p.EnsureRecord(ctx, ch); err != nil || strings.Contains(f.dump("z1"), "dGVzdA") {
		t.Fatalf("the next challenge: %v %s", err, f.dump("z1"))
	}
	if err := p.DeleteRecord(ctx, kdi.Record{Provider: DNSName, Name: ch.Name, Type: "TXT", Owner: ch.Owner}); err != nil {
		t.Fatal(err)
	}
	if got := f.dump("z1"); got != "A www.example.com 198.51.100.1 1" {
		t.Fatalf("after clean up: %s", got)
	}
}

// What Cloudflare holds is compared as what it means: an address written another way, a host
// name in other case or with its dot, the same value twice (one goes), a value asked twice.
func TestCompareByMeaning(t *testing.T) {
	f, p := newFakeAPI(t)
	zones(f)
	f.add("z1", "TXT", "_kevaso-owner.app.example.com", EncodeTXT(owner))
	f.add("z1", "AAAA", "app.example.com", "2001:DB8:0:0::9")
	f.add("z1", "CNAME", "www.example.com", "App.Example.com.")
	f.add("z1", "TXT", "_kevaso-owner.www.example.com", EncodeTXT(owner))
	n := f.mark()
	for _, r := range []kdi.Record{
		{Name: "app.example.com", Type: "AAAA", Values: []string{"2001:db8::9"}, Owner: owner},
		{Name: "www.example.com", Type: "CNAME", Values: []string{"app.example.com"}, Owner: owner},
	} {
		if err := p.EnsureRecord(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if w := f.writes(n); len(w) != 0 {
		t.Fatalf("rewrote what was already so: %v", w)
	}

	f.add("z1", "A", "app.example.com", "203.0.113.9")
	f.add("z1", "A", "app.example.com", "203.0.113.9")
	r := kdi.Record{Name: "app.example.com", Type: "A", Values: []string{"203.0.113.9", "203.0.113.9"}, Owner: owner}
	if err := p.EnsureRecord(ctx, r); err != nil {
		t.Fatal(err)
	}
	if got := f.dump("z1"); strings.Count(got, "A app.example.com 203.0.113.9") != 1 {
		t.Fatalf("one record per value: %s", got)
	}
	r.Name = "two.example.com"
	if err := p.EnsureRecord(ctx, r); err != nil {
		t.Fatal(err)
	}
	if got := f.dump("z1"); strings.Count(got, "A two.example.com 203.0.113.9") != 1 {
		t.Fatalf("a value asked twice, made once: %s", got)
	}
}

// What is refused before anything is written.
func TestRefusedBeforeWriting(t *testing.T) {
	f, p := newFakeAPI(t)
	zones(f)
	n := f.mark()
	for what, c := range map[string]struct {
		r    kdi.Record
		want error
	}{
		"another provider": {kdi.Record{Provider: "linode", Name: "a.example.com", Type: "A", Values: []string{"203.0.113.1"}, Owner: owner}, driver.ErrUnsupported},
		"an MX":            {kdi.Record{Name: "a.example.com", Type: "MX", Values: []string{"10 mx.example.com"}, Owner: owner}, driver.ErrUnsupported},
		"no owner":         {kdi.Record{Name: "a.example.com", Type: "A", Values: []string{"203.0.113.1"}}, nil},
		"IPv6 in an A":     {kdi.Record{Name: "a.example.com", Type: "A", Values: []string{"2001:db8::1"}, Owner: owner}, nil},
		"IPv4 in an AAAA":  {kdi.Record{Name: "a.example.com", Type: "AAAA", Values: []string{"203.0.113.1"}, Owner: owner}, nil},
		"a mapped IPv4":    {kdi.Record{Name: "a.example.com", Type: "AAAA", Values: []string{"::ffff:203.0.113.1"}, Owner: owner}, nil},
		"not an address":   {kdi.Record{Name: "a.example.com", Type: "A", Values: []string{"a.example.net"}, Owner: owner}, nil},
		"two CNAMEs":       {kdi.Record{Name: "a.example.com", Type: "CNAME", Values: []string{"b.example.com", "c.example.com"}, Owner: owner}, nil},
		"an empty CNAME":   {kdi.Record{Name: "a.example.com", Type: "CNAME", Values: []string{"."}, Owner: owner}, nil},
		"no zone":          {kdi.Record{Name: "a.example.net", Type: "A", Values: []string{"203.0.113.1"}, Owner: owner}, nil},
		"a zone's sibling": {kdi.Record{Name: "badexample.com", Type: "A", Values: []string{"203.0.113.1"}, Owner: owner}, nil},
	} {
		err := p.EnsureRecord(ctx, c.r)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := p.DeleteRecord(ctx, kdi.Record{Provider: "linode", Name: "a.example.com", Type: "A", Owner: owner}); !errors.Is(err, driver.ErrUnsupported) {
		t.Errorf("delete for another provider: %v", err)
	}
	if w := f.writes(n); len(w) != 0 {
		t.Fatalf("wrote: %v", w)
	}
}

// The API's answers: busy is tried again; a refused token says what the token needs and never
// shows it; a missing record being deleted is no error; listings are read to their last page.
func TestAPI(t *testing.T) {
	f, p := newFakeAPI(t)
	zones(f)
	r := kdi.Record{Name: "a.example.com", Type: "A", Values: []string{"203.0.113.1"}, Owner: owner}
	f.fail["POST /zones/z1/dns_records"] = []int{http.StatusTooManyRequests, http.StatusServiceUnavailable}
	if err := p.EnsureRecord(ctx, r); err != nil {
		t.Fatalf("busy, then fine: %v", err)
	}
	f.fail["GET /zones"] = []int{503, 503, 503, 503}
	if err := p.EnsureRecord(ctx, r); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("busy past the retries: %v", err)
	}
	f.fail["GET /zones"] = []int{http.StatusBadRequest}
	n := f.mark()
	if err := p.EnsureRecord(ctx, r); err == nil || len(f.calls)-n != 1 {
		t.Fatalf("a 400 is not tried again: %v %v", err, f.calls[n:])
	}

	bad := New("wrong-token")
	bad.API.BaseURL = p.API.BaseURL
	err := bad.EnsureRecord(ctx, r)
	if err == nil || !strings.Contains(err.Error(), "Zone, DNS, Edit") || strings.Contains(err.Error(), "wrong-token") {
		t.Fatalf("a refused token: %v", err)
	}

	// Deleted meanwhile: deleting it again is fine.
	if err := p.API.DeleteRecord(ctx, "z1", "nope"); !isNotFound(err) {
		t.Fatalf("a missing record: %v", err)
	}
	f.fail["DELETE /zones/z1/dns_records/"] = []int{http.StatusNotFound}
	if err := p.DeleteRecord(ctx, r); err != nil {
		t.Fatalf("a record gone meanwhile: %v", err)
	}
	if got := f.dump("z1"); strings.Contains(got, "_kevaso-owner.a.example.com") {
		t.Fatalf("the owner record stayed: %s", got)
	}

	// Paging: zones and records past one page.
	f.pageSize = 2
	f.zones = append([]Zone{{ID: "y1", Name: "a.test"}, {ID: "y2", Name: "b.test"}, {ID: "y3", Name: "c.test"}}, f.zones...)
	for _, v := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5"} {
		f.add("z2", "A", "many.shop.example.com", v)
	}
	f.add("z2", "TXT", "_kevaso-owner.many.shop.example.com", `"`+owner+`"`)
	if err := p.EnsureRecord(ctx, kdi.Record{Name: "many.shop.example.com", Type: "A", Values: []string{"203.0.113.5"}, Owner: owner}); err != nil {
		t.Fatal(err)
	}
	if got := f.dump("z2"); got != `A many.shop.example.com 203.0.113.5 1; TXT _kevaso-owner.many.shop.example.com "kevaso:c/ns/shop" 1` {
		t.Fatalf("paged: %s", got)
	}
}

func TestTXTCodec(t *testing.T) {
	for _, v := range []string{"", "plain", `a "quoted" \ value`, strings.Repeat("y", 255), strings.Repeat("z", 511)} {
		if got := DecodeTXT(EncodeTXT(v)); got != v {
			t.Errorf("%q → %q → %q", v, EncodeTXT(v), got)
		}
	}
	if DecodeTXT("unquoted text") != "unquoted text" || DecodeTXT(`"a" "b"`) != "ab" {
		t.Error("decode")
	}
	if EncodeTXT(strings.Repeat("y", 256)) != `"`+strings.Repeat("y", 255)+`" "y"` {
		t.Error("split at 255")
	}
}

func TestTTL(t *testing.T) {
	for in, want := range map[int]int{0: 1, -5: 1, 1: 60, 59: 60, 60: 60, 300: 300, 86400: 86400} {
		if got := TTL(in); got != want {
			t.Errorf("TTL(%d) = %d, want %d", in, got, want)
		}
	}
}

// Core's conformance suite, over the wire: it serves KDI and says Unsupported to the rest.
func TestConformance(t *testing.T) {
	_, p := newFakeAPI(t)
	drivertest.Conformance(t, drivertest.Suite{Name: DNSName, Version: Version, Controller: p})
	c := drivertest.ServeForTest(t, DNSName, Version, p)
	names, err := c.DNS.DNSProviders(ctx)
	if err != nil || len(names) != 1 || names[0] != DNSName {
		t.Fatalf("DNS providers %v %v", names, err)
	}
}
