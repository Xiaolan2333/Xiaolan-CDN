package node

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func TestPickHeadersIncludesSetCookieAndContentRange(t *testing.T) {
	src := make(http.Header)
	src.Add("Set-Cookie", "a=1; Path=/")
	src.Add("Set-Cookie", "b=2; HttpOnly")
	src.Set("Content-Range", "bytes 0-99/100")
	got := pickHeaders(src)
	if len(got["Set-Cookie"]) != 2 || got["Set-Cookie"][0] != "a=1; Path=/" {
		t.Fatalf("Set-Cookie should be preserved: %#v", got["Set-Cookie"])
	}
	if got["Content-Range"][0] != "bytes 0-99/100" {
		t.Fatalf("Content-Range should be preserved: %#v", got["Content-Range"])
	}
}

func TestCacheDecisionRejectsSetCookieEvenWhenPublic(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/x", nil)
	res := &fetched{status: http.StatusOK, header: make(http.Header)}
	res.header.Set("Cache-Control", "public, max-age=3600")
	res.header.Set("Set-Cookie", "sid=secret; Path=/")
	if ok, _ := cacheDecision(req, res, 3600, 0); ok {
		t.Fatal("Set-Cookie response must never be cached, even with Cache-Control: public")
	}
}

func TestServeEntry304PassesSetCookie(t *testing.T) {
	h := &Handler{nodeID: "n1"}
	entry := &Entry{Meta: Meta{
		Status: http.StatusOK,
		ETag:   `"v1"`,
		Headers: map[string][]string{
			"ETag":       {`"v1"`},
			"Set-Cookie": {"sid=abc; Path=/; HttpOnly"},
		},
	}}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/x", nil)
	req.Header.Set("If-None-Match", `"v1"`)
	rec := httptest.NewRecorder()
	h.serveEntry(rec, req, entry, "HIT", serveParams{st: model.DefaultDomainSettings()})
	if rec.Code != http.StatusNotModified {
		t.Fatalf("status = %d, want 304", rec.Code)
	}
	if got := rec.Header().Get("Set-Cookie"); got != "sid=abc; Path=/; HttpOnly" {
		t.Fatalf("304 response should pass Set-Cookie, got %q", got)
	}
}
