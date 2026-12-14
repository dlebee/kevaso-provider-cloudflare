package cloudflare

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/kdi"
)

// OwnerPrefix names the TXT record next to each name saying who owns it (like external-dns'
// registry, and the Linode provider): _kevaso-owner.NAME holds the owner. A name without it, or
// with another owner, is never changed.
const OwnerPrefix = "_kevaso-owner"

// OwnerTTL is the owner record's time to live.
const OwnerTTL = 300

// Types are the record types it writes.
var Types = []string{"A", "AAAA", "TXT", "CNAME"}

func managed(typ string) bool {
	for _, t := range Types {
		if t == typ {
			return true
		}
	}
	return false
}

// fqdn is name as Cloudflare names it: lower case, no trailing dot.
func fqdn(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

func ownerName(name string) string { return OwnerPrefix + "." + name }

// zone finds the zone holding name: of the zones the token can see, the longest that is a suffix.
func (p *Provider) zone(ctx context.Context, name string) (Zone, error) {
	zs, err := p.API.Zones(ctx)
	if err != nil {
		return Zone{}, fmt.Errorf("list zones: %w", err)
	}
	var best *Zone
	for i := range zs {
		d := fqdn(zs[i].Name)
		if (name == d || strings.HasSuffix(name, "."+d)) && (best == nil || len(d) > len(best.Name)) {
			best = &zs[i]
		}
	}
	if best == nil {
		return Zone{}, fmt.Errorf("no Cloudflare zone the token can edit holds %s (add the zone, and give the token Zone, DNS, Edit on it)", name)
	}
	return *best, nil
}

// TTL is the TTL Cloudflare is given for ttl: 1 (automatic) when none is set, and never below
// 60 s, the shortest Cloudflare takes outside its Enterprise plan.
func TTL(ttl int) int {
	switch {
	case ttl <= 0:
		return 1
	case ttl < 60:
		return 60
	}
	return ttl
}

// EncodeTXT is a TXT record's content: the value as quoted character strings of at most 255
// bytes, quotes and backslashes escaped (what Cloudflare asks for).
func EncodeTXT(v string) string {
	var parts []string
	for {
		n := min(len(v), 255)
		parts = append(parts, `"`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v[:n])+`"`)
		v = v[n:]
		if v == "" {
			return strings.Join(parts, " ")
		}
	}
}

// DecodeTXT is the value a TXT record's content holds: its character strings joined, or the
// content itself when it isn't quoted.
func DecodeTXT(c string) string {
	c = strings.TrimSpace(c)
	if !strings.HasPrefix(c, `"`) {
		return c
	}
	var b strings.Builder
	in := false
	for i := 0; i < len(c); i++ {
		ch := c[i]
		switch {
		case !in && ch == '"':
			in = true
		case !in:
			// between strings
		case ch == '\\' && i+1 < len(c):
			i++
			b.WriteByte(c[i])
		case ch == '"':
			in = false
		default:
			b.WriteByte(ch)
		}
	}
	return b.String()
}

// value is a record's content as compared with what is wanted: an address in its canonical
// form, a host name without its trailing dot, a TXT record's text.
func value(typ, content string) string {
	switch typ {
	case "A", "AAAA":
		if a, err := netip.ParseAddr(content); err == nil {
			return a.String()
		}
		return content
	case "CNAME":
		return fqdn(content)
	case "TXT":
		return DecodeTXT(content)
	}
	return content
}

// wanted checks r's values and gives them as compared (sorted, once each).
func wanted(r kdi.Record) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, v := range r.Values {
		switch r.Type {
		case "A", "AAAA":
			a, err := netip.ParseAddr(v)
			if err != nil || a.Zone() != "" || a.Is4() != (r.Type == "A") || a.Is4In6() {
				return nil, fmt.Errorf("%s %s: %q is not an IPv%s address", r.Name, r.Type, v, map[bool]string{true: "4", false: "6"}[r.Type == "A"])
			}
			v = a.String()
		case "CNAME":
			v = fqdn(v)
			if v == "" {
				return nil, fmt.Errorf("%s CNAME: an empty host name", r.Name)
			}
		}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	if r.Type == "CNAME" && len(out) > 1 {
		return nil, fmt.Errorf("%s CNAME: one host name, not %d", r.Name, len(out))
	}
	sort.Strings(out)
	return out, nil
}

// content is what Cloudflare is sent for value v of type typ.
func content(typ, v string) string {
	if typ == "TXT" {
		return EncodeTXT(v)
	}
	return v
}

// proxiable types carry Cloudflare's proxy flag; every record this provider writes has it off.
func proxiable(typ string) bool { return typ == "A" || typ == "AAAA" || typ == "CNAME" }

var off = false

// recordSet is what the zone has at one name: the owner records beside it, and its records by type.
type recordSet struct {
	owners []DNSRecord
	byType map[string][]DNSRecord
}

func (p *Provider) records(ctx context.Context, z Zone, name string) (recordSet, error) {
	at, err := p.API.Records(ctx, z.ID, name)
	if err != nil {
		return recordSet{}, fmt.Errorf("list the records of %s: %w", name, err)
	}
	ob, err := p.API.Records(ctx, z.ID, ownerName(name))
	if err != nil {
		return recordSet{}, fmt.Errorf("list the owner record of %s: %w", name, err)
	}
	out := recordSet{byType: map[string][]DNSRecord{}}
	for _, r := range at {
		if fqdn(r.Name) == name {
			out.byType[r.Type] = append(out.byType[r.Type], r)
		}
	}
	for _, r := range ob {
		if fqdn(r.Name) == ownerName(name) && r.Type == "TXT" {
			out.owners = append(out.owners, r)
		}
	}
	return out, nil
}

// ownedBy: whether every owner record says owner; else the owner one of them names.
func (rs recordSet) ownedBy(owner string) (bool, string) {
	if len(rs.owners) == 0 {
		return false, ""
	}
	for _, o := range rs.owners {
		if v := DecodeTXT(o.Content); v != owner {
			return false, v
		}
	}
	return true, owner
}

// anyManaged: the name has a record of a type this provider writes.
func (rs recordSet) anyManaged() bool {
	for t, xs := range rs.byType {
		if managed(t) && len(xs) > 0 {
			return true
		}
	}
	return false
}

// EnsureRecord implements kdi.DNS: name/type gets exactly r.Values, unproxied. A name someone
// else owns, or that has records of these types but no owner record (made outside Kevaso), is
// refused with driver.ErrConflict and left as it is.
func (p *Provider) EnsureRecord(ctx context.Context, r kdi.Record) error {
	ctx, cancel := p.bound(ctx)
	defer cancel()
	if r.Provider != DNSName && r.Provider != "" {
		return fmt.Errorf("DNS provider %s: %w", r.Provider, driver.ErrUnsupported)
	}
	if !managed(r.Type) {
		return fmt.Errorf("record %s: type %q (it writes %s): %w", r.Name, r.Type, strings.Join(Types, ", "), driver.ErrUnsupported)
	}
	if r.Owner == "" {
		return fmt.Errorf("record %s: no owner", r.Name)
	}
	name := fqdn(r.Name)
	want, err := wanted(r)
	if err != nil {
		return err
	}
	z, err := p.zone(ctx, name)
	if err != nil {
		return err
	}
	rs, err := p.records(ctx, z, name)
	if err != nil {
		return err
	}
	mine, who := rs.ownedBy(r.Owner)
	switch {
	case len(rs.owners) > 0 && !mine:
		return fmt.Errorf("%s %s belongs to %q: %w", name, r.Type, who, driver.ErrConflict)
	case len(rs.owners) == 0 && rs.anyManaged():
		return fmt.Errorf("%s already has records not made by Kevaso (no %s record): %w", name, ownerName(name), driver.ErrConflict)
	case len(rs.owners) == 0:
		if _, err := p.API.CreateRecord(ctx, z.ID, DNSRecord{Type: "TXT", Name: ownerName(name), Content: EncodeTXT(r.Owner), TTL: OwnerTTL}); err != nil {
			return fmt.Errorf("owner record for %s: %w", name, err)
		}
	}

	wantSet := map[string]bool{}
	for _, v := range want {
		wantSet[v] = true
	}
	have := map[string]bool{}
	var spare []DNSRecord // records of the type to reuse for a missing value, or delete
	for _, x := range rs.byType[r.Type] {
		v := value(r.Type, x.Content)
		if !wantSet[v] || have[v] {
			spare = append(spare, x)
			continue
		}
		have[v] = true
		var fix DNSRecord
		if r.TTL > 0 && x.TTL != TTL(r.TTL) {
			fix.TTL = TTL(r.TTL)
		}
		if proxiable(r.Type) && x.Proxied != nil && *x.Proxied {
			fix.Proxied = &off
		}
		if fix != (DNSRecord{}) {
			if err := p.API.UpdateRecord(ctx, z.ID, x.ID, fix); err != nil {
				return fmt.Errorf("update %s %s: %w", name, r.Type, err)
			}
		}
	}
	var missing []string
	for _, v := range want {
		if !have[v] {
			missing = append(missing, v)
		}
	}
	// A record whose value is no longer wanted takes a missing value in place (no moment
	// without one); the rest of them go, and what is still missing is created.
	for _, x := range spare {
		if len(missing) > 0 {
			up := DNSRecord{Content: content(r.Type, missing[0]), TTL: TTL(r.TTL)}
			if proxiable(r.Type) {
				up.Proxied = &off
			}
			if err := p.API.UpdateRecord(ctx, z.ID, x.ID, up); err != nil {
				return fmt.Errorf("update %s %s: %w", name, r.Type, err)
			}
			missing = missing[1:]
			continue
		}
		if err := p.API.DeleteRecord(ctx, z.ID, x.ID); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete %s %s: %w", name, r.Type, err)
		}
	}
	for _, v := range missing {
		c := DNSRecord{Type: r.Type, Name: name, Content: content(r.Type, v), TTL: TTL(r.TTL)}
		if proxiable(r.Type) {
			c.Proxied = &off
		}
		if _, err := p.API.CreateRecord(ctx, z.ID, c); err != nil {
			return fmt.Errorf("create %s %s: %w", name, r.Type, err)
		}
	}
	return nil
}

// DeleteRecord implements kdi.DNS: removes name/type, and the owner record once nothing of these
// types is left at the name. driver.ErrNotFound when there was nothing of the type (or no owner
// record); driver.ErrConflict, changing nothing, when the name is someone else's.
func (p *Provider) DeleteRecord(ctx context.Context, r kdi.Record) error {
	ctx, cancel := p.bound(ctx)
	defer cancel()
	if r.Provider != DNSName && r.Provider != "" {
		return fmt.Errorf("DNS provider %s: %w", r.Provider, driver.ErrUnsupported)
	}
	name := fqdn(r.Name)
	z, err := p.zone(ctx, name)
	if err != nil {
		return err
	}
	rs, err := p.records(ctx, z, name)
	if err != nil {
		return err
	}
	if len(rs.owners) == 0 {
		return driver.ErrNotFound
	}
	if mine, who := rs.ownedBy(r.Owner); !mine {
		return fmt.Errorf("%s belongs to %q: %w", name, who, driver.ErrConflict)
	}
	gone := len(rs.byType[r.Type]) == 0
	for _, x := range rs.byType[r.Type] {
		if err := p.API.DeleteRecord(ctx, z.ID, x.ID); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete %s %s: %w", name, r.Type, err)
		}
	}
	left := false
	for typ, xs := range rs.byType {
		if typ != r.Type && managed(typ) && len(xs) > 0 {
			left = true
		}
	}
	if !left {
		for _, o := range rs.owners {
			if err := p.API.DeleteRecord(ctx, z.ID, o.ID); err != nil && !isNotFound(err) {
				return fmt.Errorf("delete the owner record of %s: %w", name, err)
			}
		}
	}
	if gone {
		return driver.ErrNotFound
	}
	return nil
}
