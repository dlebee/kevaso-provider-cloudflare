//go:build e2e

// Package e2e runs the provider against a real Cloudflare zone: KEVASO_CLOUDFLARE_ZONE, with the
// token in the file KEVASO_CLOUDFLARE_TOKEN_FILE (Zone, DNS, Edit). It writes only names whose
// first label starts with kvt- (and their _kevaso-owner and _acme-challenge records): every write
// goes through a guard that refuses any other name, and any record that was in the zone before
// the test. At the end no kvt- record is left and every other record is as it was.
package e2e

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"kevaso.com/core/builtin/kci/acme"
	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/kci"
	"kevaso.com/core/sdk/kdi"
	"kevaso.com/provider-cloudflare/cloudflare"
)

// Prefix starts every name the e2e writes.
const Prefix = "kvt-"

// LetsEncryptStaging is the ACME directory of Let's Encrypt's staging environment (untrusted
// certificates, generous limits).
const LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"

// ours: name is one the e2e may write (kvt-…, or an owner or challenge record of one).
func ours(name, zone string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if !strings.HasSuffix(name, "."+zone) {
		return false
	}
	for _, p := range []string{cloudflare.OwnerPrefix + ".", "_acme-challenge."} {
		name = strings.TrimPrefix(name, p)
	}
	return strings.HasPrefix(name, Prefix)
}

// guard is the provider's HTTP transport in the e2e: it refuses (never sends) a write to a name
// not ours or to a record that was in the zone before the test, and counts the writes.
type guard struct {
	zone      string
	mu        sync.Mutex
	protected map[string]bool // record IDs that were there before
	writes    int
	refused   []string
}

func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet {
		if why := g.check(req); why != "" {
			g.mu.Lock()
			g.refused = append(g.refused, why)
			g.mu.Unlock()
			return nil, errors.New("e2e guard: " + why)
		}
		g.mu.Lock()
		g.writes++
		g.mu.Unlock()
	}
	return http.DefaultTransport.RoundTrip(req)
}

func (g *guard) check(req *http.Request) string {
	parts := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
	i := slices.Index(parts, "dns_records")
	if i < 0 {
		return req.Method + " " + req.URL.Path + ": not a DNS record"
	}
	if i+1 < len(parts) {
		g.mu.Lock()
		protected := g.protected == nil || g.protected[parts[i+1]]
		g.mu.Unlock()
		if protected {
			return req.Method + " of a record that was in the zone before the test"
		}
		// What the record is now: it must be one of ours.
		get, err := http.NewRequestWithContext(req.Context(), http.MethodGet, req.URL.String(), nil)
		if err != nil {
			return err.Error()
		}
		get.Header = req.Header.Clone()
		get.Header.Del("Content-Type")
		resp, err := http.DefaultTransport.RoundTrip(get)
		if err != nil {
			return "reading the record first: " + err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		var cur struct {
			Result struct {
				Name string `json:"name"`
			} `json:"result"`
		}
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&cur); err != nil || !ours(cur.Result.Name, g.zone) {
				return req.Method + " of a record named " + cur.Result.Name
			}
		}
	}
	if req.Body != nil && req.Method != http.MethodDelete {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return err.Error()
		}
		req.Body = io.NopCloser(bytes.NewReader(b))
		var r struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(b, &r)
		if req.Method == http.MethodPost && !ours(r.Name, g.zone) {
			return "POST of a record named " + r.Name
		}
		if r.Name != "" && !ours(r.Name, g.zone) {
			return req.Method + " renaming a record to " + r.Name
		}
	}
	return ""
}

func (g *guard) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.writes
}

// kit is one run's provider, zone and guard.
type kit struct {
	p    *cloudflare.Provider
	g    *guard
	zone cloudflare.Zone
	run  string // kvt-XXXXXX
	// before are the zone's other records when the test started, by ID.
	before map[string]cloudflare.DNSRecord
}

func setup(t *testing.T) *kit {
	t.Helper()
	file, zoneName := os.Getenv("KEVASO_CLOUDFLARE_TOKEN_FILE"), strings.ToLower(os.Getenv("KEVASO_CLOUDFLARE_ZONE"))
	if file == "" || zoneName == "" {
		t.Skip("set KEVASO_CLOUDFLARE_TOKEN_FILE (a file holding the token) and KEVASO_CLOUDFLARE_ZONE")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("the token file: %v", errors.Unwrap(err)) // the path is the user's; the error says why
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		t.Fatal("the token file is empty")
	}
	g := &guard{zone: zoneName}
	p := cloudflare.New(token)
	p.API.HTTP = &http.Client{Timeout: cloudflare.RequestTimeout, Transport: g}
	ctx := context.Background()
	zs, err := p.API.Zones(ctx)
	if err != nil {
		t.Fatal(err)
	}
	k := &kit{p: p, g: g, run: Prefix + randHex(3)}
	for _, z := range zs {
		if strings.EqualFold(z.Name, zoneName) {
			k.zone = z
		}
	}
	if k.zone.ID == "" {
		t.Fatalf("the token sees no zone %s (%d zones)", zoneName, len(zs))
	}
	all, err := p.API.AllRecords(ctx, k.zone.ID)
	if err != nil {
		t.Fatal(err)
	}
	k.before = map[string]cloudflare.DNSRecord{}
	protected := map[string]bool{}
	left := 0
	for _, r := range all {
		if ours(r.Name, zoneName) {
			left++
			continue
		}
		k.before[r.ID] = r
		protected[r.ID] = true
	}
	g.mu.Lock()
	g.protected = protected
	g.mu.Unlock()
	t.Logf("zone: snapshot of %d records not the e2e's (id, type, name, content, ttl, proxied, modified_on; never written), %d kvt- records from an earlier run", len(k.before), left)
	if left > 0 {
		k.sweep(t)
	}
	t.Cleanup(func() { k.sweep(t); k.checkUntouched(t) })
	return k
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// name is a kvt- name of this run in the zone.
func (k *kit) name(suffix string) string {
	if suffix != "" {
		suffix = "-" + suffix
	}
	return k.run + suffix + "." + k.zone.Name
}

// sweep deletes every kvt- record of the zone (the guard refuses anything else).
func (k *kit) sweep(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	all, err := k.p.API.AllRecords(ctx, k.zone.ID)
	if err != nil {
		t.Errorf("sweep: %v", err)
		return
	}
	n := 0
	for _, r := range all {
		if !ours(r.Name, k.zone.Name) {
			continue
		}
		if err := k.p.API.DeleteRecord(ctx, k.zone.ID, r.ID); err != nil && !errors.Is(err, driver.ErrNotFound) {
			t.Errorf("sweep %s %s: %v", r.Type, r.Name, err)
		}
		n++
	}
	if n > 0 {
		t.Logf("swept %d kvt- records", n)
	}
}

// checkUntouched: no kvt- record left, every other record as it was, and the guard refused
// nothing.
func (k *kit) checkUntouched(t *testing.T) {
	t.Helper()
	all, err := k.p.API.AllRecords(context.Background(), k.zone.ID)
	if err != nil {
		t.Errorf("check the zone: %v", err)
		return
	}
	now := map[string]cloudflare.DNSRecord{}
	for _, r := range all {
		if ours(r.Name, k.zone.Name) {
			t.Errorf("left behind: %s %s", r.Type, r.Name)
			continue
		}
		now[r.ID] = r
	}
	// Any difference outside kvt- fails loudly. Only IDs and field names are logged: the
	// records' names and contents are the zone owner's.
	for id, b := range k.before {
		a, ok := now[id]
		if !ok {
			t.Errorf("PROTECTED RECORD CHANGED: record %s (not the e2e's) is gone", id)
			continue
		}
		if d := differs(b, a); len(d) > 0 {
			t.Errorf("PROTECTED RECORD CHANGED: record %s (not the e2e's) changed: %s", id, strings.Join(d, ", "))
		}
	}
	for id := range now {
		if _, ok := k.before[id]; !ok {
			t.Errorf("PROTECTED ZONE CHANGED: record %s, not kvt-, appeared during the run", id)
		}
	}
	k.g.mu.Lock()
	defer k.g.mu.Unlock()
	if len(k.g.refused) > 0 {
		t.Errorf("the guard refused %d writes: %v", len(k.g.refused), k.g.refused)
	}
	if !t.Failed() {
		t.Logf("clean: no kvt- record left; the %d other records unchanged", len(k.before))
	}
}

// differs names the fields of a record snapshot that changed: id, type, name, content, ttl,
// proxied, and Cloudflare's own modified_on.
func differs(b, a cloudflare.DNSRecord) []string {
	var d []string
	if a.ID != b.ID {
		d = append(d, "id")
	}
	if a.Type != b.Type {
		d = append(d, "type")
	}
	if a.Name != b.Name {
		d = append(d, "name")
	}
	if a.Content != b.Content {
		d = append(d, "content")
	}
	if a.TTL != b.TTL {
		d = append(d, "ttl")
	}
	if (a.Proxied == nil) != (b.Proxied == nil) || (a.Proxied != nil && *a.Proxied != *b.Proxied) {
		d = append(d, "proxied")
	}
	if a.ModifiedOn != b.ModifiedOn {
		d = append(d, "modified_on")
	}
	return d
}

// at is what the zone has at name, as "TYPE content ttl[ proxied]", sorted.
func (k *kit) at(t *testing.T, name string) []string {
	t.Helper()
	rs, err := k.p.API.Records(context.Background(), k.zone.ID, name)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rs {
		s := fmt.Sprintf("%s %s %d", r.Type, r.Content, r.TTL)
		if r.Proxied != nil && *r.Proxied {
			s += " proxied"
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func (k *kit) expect(t *testing.T, name string, want ...string) {
	t.Helper()
	sort.Strings(want)
	if got := k.at(t, name); !slices.Equal(got, want) {
		t.Fatalf("%s:\n got %q\nwant %q", name, got, want)
	}
}

// lookup asks the zone's own name servers for name/typ until want shows (Cloudflare's edge
// takes a few seconds).
func (k *kit) lookup(t *testing.T, name, typ string, want ...string) {
	t.Helper()
	if len(k.zone.NameServers) == 0 {
		t.Log("the zone lists no name servers: not looked up")
		return
	}
	ns := k.zone.NameServers[0]
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, net.JoinHostPort(ns, "53"))
	}}
	sort.Strings(want)
	var got []string
	deadline := time.Now().Add(2 * time.Minute)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var err error
		switch typ {
		case "TXT":
			got, err = res.LookupTXT(ctx, name)
		case "CNAME":
			var c string
			c, err = res.LookupCNAME(ctx, name)
			got = []string{strings.TrimSuffix(c, ".")}
		default:
			var ips []net.IP
			ips, err = res.LookupIP(ctx, map[string]string{"A": "ip4", "AAAA": "ip6"}[typ], name)
			got = nil
			for _, ip := range ips {
				got = append(got, ip.String())
			}
		}
		cancel()
		sort.Strings(got)
		if err == nil && slices.Equal(got, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s %s at %s: %q %v, want %q", name, typ, ns, got, err, want)
		}
		time.Sleep(3 * time.Second)
	}
}

const owner = "kevaso:e2e/kvt"

// Every record type through the provider on the real zone: made unproxied with the owner record,
// seen by the zone's name servers, asked again with no write, changed, refused for a name made
// outside Kevaso or owned by another, deleted with nothing left.
func TestCloudflareDNS(t *testing.T) {
	k := setup(t)
	ctx := context.Background()
	host, alias, foreign := k.name(""), k.name("c"), k.name("foreign")
	ownerTXT := fmt.Sprintf("TXT %s 300", cloudflare.EncodeTXT(owner))

	a := kdi.Record{Provider: cloudflare.DNSName, Name: host, Type: "A", Values: []string{"192.0.2.10"}, TTL: 120, Owner: owner}
	aaaa := kdi.Record{Provider: cloudflare.DNSName, Name: host, Type: "AAAA", Values: []string{"2001:DB8::10"}, TTL: 120, Owner: owner}
	txt := kdi.Record{Provider: cloudflare.DNSName, Name: host, Type: "TXT", Values: []string{`kevaso "e2e"`, "v=spf1 -all"}, TTL: 120, Owner: owner}
	cname := kdi.Record{Provider: cloudflare.DNSName, Name: alias, Type: "CNAME", Values: []string{host + "."}, TTL: 120, Owner: owner}
	all := []kdi.Record{a, aaaa, txt, cname}

	t.Run("create", func(t *testing.T) {
		for _, r := range all {
			if err := k.p.EnsureRecord(ctx, r); err != nil {
				t.Fatalf("%s %s: %v", r.Name, r.Type, err)
			}
		}
		k.expect(t, host, "A 192.0.2.10 120", "AAAA 2001:db8::10 120", `TXT "kevaso \"e2e\"" 120`, `TXT "v=spf1 -all" 120`)
		k.expect(t, alias, "CNAME "+host+" 120")
		k.expect(t, cloudflare.OwnerPrefix+"."+host, ownerTXT)
		k.expect(t, cloudflare.OwnerPrefix+"."+alias, ownerTXT)
		k.lookup(t, host, "A", "192.0.2.10")
		k.lookup(t, host, "AAAA", "2001:db8::10")
		k.lookup(t, host, "TXT", `kevaso "e2e"`, "v=spf1 -all")
		k.lookup(t, alias, "CNAME", host)
	})
	t.Run("again: no write", func(t *testing.T) {
		n := k.g.count()
		for _, r := range all {
			if err := k.p.EnsureRecord(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
		if w := k.g.count() - n; w != 0 {
			t.Fatalf("%d writes asking again", w)
		}
	})
	t.Run("update", func(t *testing.T) {
		a.Values, a.TTL = []string{"192.0.2.11", "192.0.2.12"}, 300
		txt.Values = []string{"v=spf1 -all"}
		cname.Values = []string{"example.com"}
		for _, r := range []kdi.Record{a, txt, cname} {
			if err := k.p.EnsureRecord(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
		k.expect(t, host, "A 192.0.2.11 300", "A 192.0.2.12 300", "AAAA 2001:db8::10 120", `TXT "v=spf1 -all" 120`)
		k.expect(t, alias, "CNAME example.com 120")
		a.Values = []string{"192.0.2.12"}
		if err := k.p.EnsureRecord(ctx, a); err != nil {
			t.Fatal(err)
		}
		k.expect(t, host, "A 192.0.2.12 300", "AAAA 2001:db8::10 120", `TXT "v=spf1 -all" 120`)
		k.lookup(t, host, "A", "192.0.2.12")
		k.lookup(t, alias, "CNAME", "example.com")
	})
	t.Run("a name made outside Kevaso is refused", func(t *testing.T) {
		made, err := k.p.API.CreateRecord(ctx, k.zone.ID, cloudflare.DNSRecord{Type: "A", Name: foreign, Content: "192.0.2.99", TTL: 1})
		if err != nil {
			t.Fatal(err)
		}
		n := k.g.count()
		for _, r := range []kdi.Record{
			{Provider: cloudflare.DNSName, Name: foreign, Type: "A", Values: []string{"192.0.2.1"}, Owner: owner},
			{Provider: cloudflare.DNSName, Name: foreign, Type: "TXT", Values: []string{"x"}, Owner: owner},
		} {
			if err := k.p.EnsureRecord(ctx, r); !errors.Is(err, driver.ErrConflict) {
				t.Errorf("ensure %s: %v (want a conflict)", r.Type, err)
			}
			if err := k.p.DeleteRecord(ctx, r); !errors.Is(err, driver.ErrNotFound) {
				t.Errorf("delete %s: %v (want not found: nothing of ours)", r.Type, err)
			}
		}
		if w := k.g.count() - n; w != 0 {
			t.Fatalf("%d writes to a name not ours", w)
		}
		rs, err := k.p.API.Records(ctx, k.zone.ID, foreign)
		if err != nil || len(rs) != 1 || rs[0].ID != made.ID || rs[0].Content != "192.0.2.99" || rs[0].ModifiedOn != made.ModifiedOn {
			t.Fatalf("the foreign record changed: %+v %v", rs, err)
		}
		k.expect(t, cloudflare.OwnerPrefix+"."+foreign)
		if err := k.p.API.DeleteRecord(ctx, k.zone.ID, made.ID); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("another owner's name is refused", func(t *testing.T) {
		n := k.g.count()
		other := a
		other.Owner, other.Values = "kevaso:another/cluster", []string{"192.0.2.66"}
		if err := k.p.EnsureRecord(ctx, other); !errors.Is(err, driver.ErrConflict) {
			t.Errorf("ensure: %v", err)
		}
		if err := k.p.DeleteRecord(ctx, other); !errors.Is(err, driver.ErrConflict) {
			t.Errorf("delete: %v", err)
		}
		if w := k.g.count() - n; w != 0 {
			t.Fatalf("%d writes to another owner's name", w)
		}
		k.expect(t, host, "A 192.0.2.12 300", "AAAA 2001:db8::10 120", `TXT "v=spf1 -all" 120`)
	})
	t.Run("delete", func(t *testing.T) {
		for i, r := range []kdi.Record{a, aaaa, txt} {
			if err := k.p.DeleteRecord(ctx, r); err != nil {
				t.Fatalf("%s: %v", r.Type, err)
			}
			if i < 2 {
				k.expect(t, cloudflare.OwnerPrefix+"."+host, ownerTXT) // kept while a type is left
			}
		}
		if err := k.p.DeleteRecord(ctx, cname); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{host, alias, cloudflare.OwnerPrefix + "." + host, cloudflare.OwnerPrefix + "." + alias} {
			k.expect(t, n)
		}
		if err := k.p.DeleteRecord(ctx, a); !errors.Is(err, driver.ErrNotFound) {
			t.Fatalf("delete twice: %v", err)
		}
	})
}

// solver is a dns01 DNS provider as core's control plane makes one from a plugin's KDI
// (internal/controllers/provider.DNSProvider): a TXT with TTL 60 under the cluster's acme owner.
type solver struct {
	p     *cloudflare.Provider
	owner string
}

func (s solver) Present(ctx context.Context, fqdn, value string) error {
	return s.p.EnsureRecord(ctx, kdi.Record{Provider: cloudflare.DNSName, Name: strings.TrimSuffix(fqdn, "."), Type: "TXT", Values: []string{value}, TTL: 60, Owner: s.owner})
}

func (s solver) CleanUp(ctx context.Context, fqdn, _ string) error {
	err := s.p.DeleteRecord(ctx, kdi.Record{Provider: cloudflare.DNSName, Name: strings.TrimSuffix(fqdn, "."), Type: "TXT", Owner: s.owner})
	if errors.Is(err, driver.ErrNotFound) {
		return nil
	}
	return err
}

type memStore struct{ m sync.Map }

func (s *memStore) Get(_ context.Context, issuer, key string) ([]byte, error) {
	if v, ok := s.m.Load(issuer + "/" + key); ok {
		return v.([]byte), nil
	}
	return nil, acme.ErrNotFound
}

func (s *memStore) Put(_ context.Context, issuer, key string, value []byte) error {
	s.m.Store(issuer+"/"+key, value)
	return nil
}

// A certificate from Let's Encrypt's staging for a kvt- name, through core's acme cert-controller
// with a dns01 solver on this provider; the challenge record is gone afterwards.
func TestDNS01LetsEncryptStaging(t *testing.T) {
	k := setup(t)
	host := k.name("acme")
	c := &acme.Controller{DNSProviders: map[string]acme.DNSProvider{cloudflare.DNSName: solver{p: k.p, owner: "kevaso:e2e/acme"}}, Store: &memStore{}}
	cfg, _ := json.Marshal(acme.Config{Server: LetsEncryptStaging, Solvers: []acme.SolverConfig{{DNS01: &acme.DNS01{Provider: cloudflare.DNSName, PropagationSeconds: 20}}}})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}}, crypto.Signer(key))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	chain, err := c.Issue(ctx, kci.Request{Issuer: "e2e", Config: cfg, Hosts: []string{host}, CSR: csr})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(leaf.DNSNames, []string{host}) || !strings.Contains(strings.ToUpper(leaf.Issuer.String()), "STAGING") {
		t.Fatalf("certificate for %v from %s", leaf.DNSNames, leaf.Issuer)
	}
	t.Logf("issued by %s for %v, until %s", leaf.Issuer.CommonName, leaf.DNSNames, leaf.NotAfter.Format(time.DateOnly))
	k.expect(t, "_acme-challenge."+host)
	k.expect(t, cloudflare.OwnerPrefix+"._acme-challenge."+host)
}

// The snapshot comparison notices a change to each field it keeps (no zone needed).
func TestDiffers(t *testing.T) {
	no, yes := false, true
	b := cloudflare.DNSRecord{ID: "1", Type: "A", Name: "www.example.com", Content: "192.0.2.1", TTL: 1, Proxied: &no, ModifiedOn: "t0"}
	if d := differs(b, b); len(d) != 0 {
		t.Fatalf("the same record: %v", d)
	}
	for field, a := range map[string]cloudflare.DNSRecord{
		"type":        {ID: "1", Type: "AAAA", Name: b.Name, Content: b.Content, TTL: 1, Proxied: &no, ModifiedOn: "t0"},
		"name":        {ID: "1", Type: "A", Name: "x.example.com", Content: b.Content, TTL: 1, Proxied: &no, ModifiedOn: "t0"},
		"content":     {ID: "1", Type: "A", Name: b.Name, Content: "192.0.2.2", TTL: 1, Proxied: &no, ModifiedOn: "t0"},
		"ttl":         {ID: "1", Type: "A", Name: b.Name, Content: b.Content, TTL: 300, Proxied: &no, ModifiedOn: "t0"},
		"proxied":     {ID: "1", Type: "A", Name: b.Name, Content: b.Content, TTL: 1, Proxied: &yes, ModifiedOn: "t0"},
		"modified_on": {ID: "1", Type: "A", Name: b.Name, Content: b.Content, TTL: 1, Proxied: &no, ModifiedOn: "t1"},
	} {
		if d := differs(b, a); !slices.Equal(d, []string{field}) {
			t.Errorf("%s changed: %v", field, d)
		}
	}
}
