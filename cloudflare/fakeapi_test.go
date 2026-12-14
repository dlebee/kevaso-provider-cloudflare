package cloudflare

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeAPI is Cloudflare's API as far as the provider uses it: zones (listed), and DNS records
// (listed by exact name, created, patched, deleted), paged like the real one, with its envelope.
// Like Cloudflare, it refuses a CNAME beside any other record at a name, and a second record
// with the same type, name and content.
type fakeAPI struct {
	mu      sync.Mutex
	zones   []Zone
	records map[string][]DNSRecord // by zone ID
	next    int
	calls   []string // METHOD path?name (writes and reads)
	token   string
	// fail answers the next requests matching a prefix ("POST /zones/z1/dns_records") with
	// this status, once each.
	fail map[string][]int
	// pageSize is the largest page it answers (default 100).
	pageSize int
	// unowned are the updates and deletes of a record whose name had no _kevaso-owner record
	// (an owner record itself counts as marked): every test fails if there is one.
	unowned []string
}

func newFakeAPI(t *testing.T) (*fakeAPI, *Provider) {
	t.Helper()
	f := &fakeAPI{records: map[string][]DNSRecord{}, next: 100, token: "test-token", fail: map[string][]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	t.Cleanup(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.unowned) > 0 {
			t.Errorf("updated or deleted records without our owner marking: %v", f.unowned)
		}
	})
	p := New(f.token)
	p.API.BaseURL = srv.URL
	p.API.RetryWait = 1
	return f, p
}

func (f *fakeAPI) answer(w http.ResponseWriter, status int, result any, info map[string]int, errs ...APIMessage) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body := map[string]any{"success": status/100 == 2, "errors": errs, "messages": []any{}, "result": result}
	if errs == nil {
		body["errors"] = []any{}
	}
	if info != nil {
		body["result_info"] = info
	}
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	call := r.Method + " " + r.URL.Path
	if n := r.URL.Query().Get("name"); n != "" {
		call += "?" + n
	}
	f.calls = append(f.calls, call)
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		f.answer(w, http.StatusForbidden, nil, nil, APIMessage{Code: 10000, Message: "Authentication error"})
		return
	}
	for prefix, codes := range f.fail {
		if strings.HasPrefix(call, prefix) && len(codes) > 0 {
			f.fail[prefix] = codes[1:]
			if codes[0] == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", "0")
			}
			f.answer(w, codes[0], nil, nil, APIMessage{Code: 971, Message: "please wait and consider throttling your request speed"})
			return
		}
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(parts) == 1 && parts[0] == "zones" && r.Method == http.MethodGet:
		f.page(w, r, f.zones)
	case len(parts) == 3 && parts[0] == "zones" && parts[2] == "dns_records":
		z := parts[1]
		if !f.hasZone(z) {
			f.answer(w, http.StatusNotFound, nil, nil, APIMessage{Code: 7003, Message: "Could not route to /zones/" + z})
			return
		}
		switch r.Method {
		case http.MethodGet:
			var out []DNSRecord
			name := r.URL.Query().Get("name")
			for _, x := range f.records[z] {
				if name == "" || x.Name == name {
					out = append(out, x)
				}
			}
			f.page(w, r, out)
		case http.MethodPost:
			var x DNSRecord
			b, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(b, &x); err != nil || x.Type == "" || x.Name == "" || x.Content == "" {
				f.answer(w, http.StatusBadRequest, nil, nil, APIMessage{Code: 9000, Message: "bad record " + string(b)})
				return
			}
			if msg := f.refuse(z, x, ""); msg != "" {
				f.answer(w, http.StatusBadRequest, nil, nil, APIMessage{Code: 81053, Message: msg})
				return
			}
			f.next++
			x.ID = fmt.Sprintf("r%d", f.next)
			if x.TTL == 0 {
				x.TTL = 1
			}
			if x.Proxied == nil && proxiable(x.Type) {
				// A zone can proxy new records by default: only an explicit false is unproxied.
				yes := true
				x.Proxied = &yes
			}
			f.records[z] = append(f.records[z], x)
			f.answer(w, http.StatusOK, x, nil)
		default:
			f.answer(w, http.StatusMethodNotAllowed, nil, nil, APIMessage{Code: 10405, Message: "method not allowed"})
		}
	case len(parts) == 4 && parts[0] == "zones" && parts[2] == "dns_records":
		z, id := parts[1], parts[3]
		i := f.index(z, id)
		if i < 0 {
			f.answer(w, http.StatusNotFound, nil, nil, APIMessage{Code: 81044, Message: "Record does not exist."})
			return
		}
		if x := f.records[z][i]; !f.marked(z, x) {
			f.unowned = append(f.unowned, r.Method+" "+x.Type+" "+x.Name)
		}
		switch r.Method {
		case http.MethodDelete:
			f.records[z] = append(f.records[z][:i], f.records[z][i+1:]...)
			f.answer(w, http.StatusOK, map[string]string{"id": id}, nil)
		case http.MethodPatch:
			var up DNSRecord
			b, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(b, &up); err != nil {
				f.answer(w, http.StatusBadRequest, nil, nil, APIMessage{Code: 9000, Message: "bad patch"})
				return
			}
			x := f.records[z][i]
			if up.Content != "" {
				x.Content = up.Content
			}
			if up.TTL != 0 {
				x.TTL = up.TTL
			}
			if up.Proxied != nil {
				v := *up.Proxied
				x.Proxied = &v
			}
			if msg := f.refuse(z, x, id); msg != "" {
				f.answer(w, http.StatusBadRequest, nil, nil, APIMessage{Code: 81053, Message: msg})
				return
			}
			f.records[z][i] = x
			f.answer(w, http.StatusOK, x, nil)
		default:
			f.answer(w, http.StatusMethodNotAllowed, nil, nil, APIMessage{Code: 10405, Message: "method not allowed"})
		}
	default:
		f.answer(w, http.StatusNotFound, nil, nil, APIMessage{Code: 7000, Message: "No route for that URI"})
	}
}

// refuse is Cloudflare's reason to refuse x in zone z (besides record skip): a CNAME beside
// another record, or the same record twice.
func (f *fakeAPI) refuse(z string, x DNSRecord, skip string) string {
	for _, o := range f.records[z] {
		if o.ID == skip || o.Name != x.Name {
			continue
		}
		if o.Type == "CNAME" || x.Type == "CNAME" {
			return "An A, AAAA, or CNAME record with that host already exists."
		}
		if o.Type == x.Type && o.Content == x.Content {
			return "An identical record already exists."
		}
	}
	return ""
}

// marked: x is an owner record, or its name has one (a TXT at _kevaso-owner.NAME).
func (f *fakeAPI) marked(z string, x DNSRecord) bool {
	if x.Type == "TXT" && strings.HasPrefix(x.Name, OwnerPrefix+".") {
		return true
	}
	for _, o := range f.records[z] {
		if o.Type == "TXT" && o.Name == OwnerPrefix+"."+x.Name {
			return true
		}
	}
	return false
}

func (f *fakeAPI) hasZone(id string) bool {
	for _, z := range f.zones {
		if z.ID == id {
			return true
		}
	}
	return false
}

func (f *fakeAPI) index(z, id string) int {
	for i, x := range f.records[z] {
		if x.ID == id {
			return i
		}
	}
	return -1
}

func page[T any](f *fakeAPI, w http.ResponseWriter, r *http.Request, all []T) {
	size := f.pageSize
	if size <= 0 {
		size = 100
	}
	if n, err := strconv.Atoi(r.URL.Query().Get("per_page")); err == nil && n < size {
		size = n
	}
	p, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if p < 1 {
		p = 1
	}
	total := max((len(all)+size-1)/size, 1)
	lo, hi := min((p-1)*size, len(all)), min(p*size, len(all))
	out := all[lo:hi]
	if out == nil {
		out = []T{}
	}
	f.answer(w, http.StatusOK, out, map[string]int{"page": p, "per_page": size, "total_pages": total, "count": len(out), "total_count": len(all)})
}

func (f *fakeAPI) page(w http.ResponseWriter, r *http.Request, all any) {
	switch v := all.(type) {
	case []Zone:
		page(f, w, r, v)
	case []DNSRecord:
		page(f, w, r, v)
	}
}

// add puts a record in zone z as if made outside the provider.
func (f *fakeAPI) add(z, typ, name, content string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	id := fmt.Sprintf("r%d", f.next)
	no := false
	f.records[z] = append(f.records[z], DNSRecord{ID: id, Type: typ, Name: name, Content: content, TTL: 1, Proxied: &no})
	return id
}

// dump is zone z's records, sorted: "TYPE NAME CONTENT TTL[ proxied]".
func (f *fakeAPI) dump(z string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, x := range f.records[z] {
		s := fmt.Sprintf("%s %s %s %d", x.Type, x.Name, x.Content, x.TTL)
		if x.Proxied != nil && *x.Proxied {
			s += " proxied"
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return strings.Join(out, "; ")
}

// writes are the calls since n that change something.
func (f *fakeAPI) writes(n int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls[n:] {
		if !strings.HasPrefix(c, "GET ") {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeAPI) mark() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}
