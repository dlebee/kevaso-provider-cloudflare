package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"kevaso.com/core/sdk/driver"
)

// BaseURL is Cloudflare's API.
const BaseURL = "https://api.cloudflare.com/client/v4"

// How long the Cloudflare API gets: each request RequestTimeout, a busy or rate-limited answer
// (429, 502, 503, 504) tried again at most Retries times, waiting at most RetryWait (Retry-After
// is respected up to that); a whole call at most DefaultCallTimeout.
const (
	RequestTimeout     = 30 * time.Second
	Retries            = 3
	RetryWait          = 10 * time.Second
	DefaultCallTimeout = 90 * time.Second
)

// API is the part of Cloudflare's API the provider calls: zones (read) and their DNS records.
// The token is sent as a bearer token and never appears in an error.
type API struct {
	BaseURL   string // default BaseURL
	Token     string
	HTTP      *http.Client
	UserAgent string
	// Retries and RetryWait: see the constants (0: their defaults; tests set RetryWait small).
	Retries   int
	RetryWait time.Duration
}

// Zone is a Cloudflare zone.
type Zone struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	NameServers []string `json:"name_servers,omitempty"`
}

// DNSRecord is one Cloudflare DNS record. Name is fully qualified, without the trailing dot.
type DNSRecord struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type,omitempty"`
	Name    string `json:"name,omitempty"`
	Content string `json:"content,omitempty"`
	TTL     int    `json:"ttl,omitempty"`
	Proxied *bool  `json:"proxied,omitempty"`
	// ModifiedOn is when Cloudflare last changed it (read only: never sent).
	ModifiedOn string `json:"modified_on,omitempty"`
}

// APIError is an answer other than success.
type APIError struct {
	Status   int
	Errors   []APIMessage
	Request  string // METHOD path, no query, no header
	Response string // the body when it wasn't Cloudflare's JSON (cut short)
}

// APIMessage is one of an answer's errors.
type APIMessage struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *APIError) Error() string {
	var parts []string
	for _, m := range e.Errors {
		parts = append(parts, fmt.Sprintf("%s (%d)", m.Message, m.Code))
	}
	if len(parts) == 0 && e.Response != "" {
		parts = append(parts, e.Response)
	}
	msg := fmt.Sprintf("the Cloudflare API, %s: HTTP %d", e.Request, e.Status)
	if len(parts) > 0 {
		msg += ": " + strings.Join(parts, "; ")
	}
	if e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden {
		msg += " (is the token valid, with permission Zone, DNS, Edit on this zone?)"
	}
	return msg
}

// Unwrap makes a 404 driver.ErrNotFound.
func (e *APIError) Unwrap() error {
	if e.Status == http.StatusNotFound {
		return driver.ErrNotFound
	}
	return nil
}

type envelope struct {
	Success    bool            `json:"success"`
	Errors     []APIMessage    `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *struct {
		Page       int `json:"page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

func (a *API) base() string {
	if a.BaseURL != "" {
		return strings.TrimSuffix(a.BaseURL, "/")
	}
	return BaseURL
}

func retryable(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// do sends one request (tried again while the API is busy) and decodes its result into out.
// totalPages is the answer's result_info.total_pages (0 when it has none).
func (a *API) do(ctx context.Context, method, path string, q url.Values, body, out any) (totalPages int, err error) {
	var payload []byte
	if body != nil {
		if payload, err = json.Marshal(body); err != nil {
			return 0, err
		}
	}
	u := a.base() + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	hc := a.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: RequestTimeout}
	}
	retries, wait := a.Retries, a.RetryWait
	if retries <= 0 {
		retries = Retries
	}
	if wait <= 0 {
		wait = RetryWait
	}
	what := method + " " + path
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(payload))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+a.Token)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if a.UserAgent != "" {
			req.Header.Set("User-Agent", a.UserAgent)
		}
		resp, err := hc.Do(req)
		if err != nil {
			// The URL is in the error; it carries no secret (the token is a header).
			return 0, fmt.Errorf("the Cloudflare API, %s: %w", what, err)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		_ = resp.Body.Close()
		if err != nil {
			return 0, fmt.Errorf("the Cloudflare API, %s: %w", what, err)
		}
		if retryable(resp.StatusCode) && attempt < retries {
			d := wait
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s >= 0 && time.Duration(s)*time.Second < wait {
				d = time.Duration(s) * time.Second
			}
			select {
			case <-ctx.Done():
				return 0, fmt.Errorf("the Cloudflare API, %s: %w", what, ctx.Err())
			case <-time.After(d):
			}
			continue
		}
		var env envelope
		jerr := json.Unmarshal(b, &env)
		if resp.StatusCode/100 != 2 || jerr != nil || !env.Success {
			e := &APIError{Status: resp.StatusCode, Errors: env.Errors, Request: what}
			if jerr != nil {
				e.Response = strings.TrimSpace(string(b[:min(len(b), 200)]))
			}
			return 0, e
		}
		if out != nil && len(env.Result) > 0 {
			if err := json.Unmarshal(env.Result, out); err != nil {
				return 0, fmt.Errorf("the Cloudflare API, %s: %w", what, err)
			}
		}
		if env.ResultInfo != nil {
			totalPages = env.ResultInfo.TotalPages
		}
		return totalPages, nil
	}
}

// list gets every page of a listing.
func list[T any](ctx context.Context, a *API, path string, q url.Values) ([]T, error) {
	var all []T
	for page := 1; ; page++ {
		q.Set("page", strconv.Itoa(page))
		var got []T
		total, err := a.do(ctx, http.MethodGet, path, q, nil, &got)
		if err != nil {
			return nil, err
		}
		all = append(all, got...)
		if page >= total || len(got) == 0 {
			return all, nil
		}
	}
}

// Zones are the zones the token can see.
func (a *API) Zones(ctx context.Context) ([]Zone, error) {
	return list[Zone](ctx, a, "/zones", url.Values{"per_page": {"50"}})
}

// Records are a zone's records named name (every type).
func (a *API) Records(ctx context.Context, zone, name string) ([]DNSRecord, error) {
	return list[DNSRecord](ctx, a, "/zones/"+url.PathEscape(zone)+"/dns_records", url.Values{"name": {name}, "per_page": {"100"}})
}

// AllRecords are every record of a zone (the e2e's sweep and its check that nothing else changed).
func (a *API) AllRecords(ctx context.Context, zone string) ([]DNSRecord, error) {
	return list[DNSRecord](ctx, a, "/zones/"+url.PathEscape(zone)+"/dns_records", url.Values{"per_page": {"100"}})
}

// CreateRecord creates r in zone.
func (a *API) CreateRecord(ctx context.Context, zone string, r DNSRecord) (DNSRecord, error) {
	var out DNSRecord
	_, err := a.do(ctx, http.MethodPost, "/zones/"+url.PathEscape(zone)+"/dns_records", nil, r, &out)
	return out, err
}

// UpdateRecord changes the fields of r that are set (PATCH).
func (a *API) UpdateRecord(ctx context.Context, zone, id string, r DNSRecord) error {
	_, err := a.do(ctx, http.MethodPatch, "/zones/"+url.PathEscape(zone)+"/dns_records/"+url.PathEscape(id), nil, r, nil)
	return err
}

// DeleteRecord deletes a record (driver.ErrNotFound when it isn't there).
func (a *API) DeleteRecord(ctx context.Context, zone, id string) error {
	_, err := a.do(ctx, http.MethodDelete, "/zones/"+url.PathEscape(zone)+"/dns_records/"+url.PathEscape(id), nil, nil, nil)
	return err
}

// isNotFound: the API said 404.
func isNotFound(err error) bool { return errors.Is(err, driver.ErrNotFound) }
