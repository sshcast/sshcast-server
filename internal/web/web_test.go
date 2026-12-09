package web

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestHandleCoordinatorsIncludesOperatorURL(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/web/coordinators?domain=https://coord1.example.com", nil)
	rec := httptest.NewRecorder()

	HandleCoordinators(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if payload["ok"] != true {
		t.Fatalf("expected ok=true, got %v", payload["ok"])
	}
	if payload["domain"] != "https://coord1.example.com" {
		t.Fatalf("unexpected domain: %v", payload["domain"])
	}
	if _, hasOpURL := payload["operator_url"]; !hasOpURL {
		t.Fatalf("expected operator_url key in JSON response: %+v", payload)
	}
	servers, ok := payload["servers"].([]any)
	if !ok || len(servers) != 1 || servers[0] != "https://coord1.example.com" {
		t.Fatalf("unexpected servers field: %#v", payload["servers"])
	}

	// Empty domain should also include operator_url key cleanly.
	emptyReq := httptest.NewRequest(http.MethodGet, "/web/coordinators", nil)
	emptyRec := httptest.NewRecorder()
	HandleCoordinators(emptyRec, emptyReq)
	var emptyPayload map[string]any
	if err := json.Unmarshal(emptyRec.Body.Bytes(), &emptyPayload); err != nil {
		t.Fatalf("unmarshal empty response: %v", err)
	}
	if _, hasOpURL := emptyPayload["operator_url"]; !hasOpURL {
		t.Fatalf("expected operator_url key on empty domain response: %+v", emptyPayload)
	}
}

func TestHandleCoordinatorsWithDefaultsAndAssetHeaders(t *testing.T) {
	h := HandleCoordinatorsWithDefaults("https://c1.example.com", "https://op.example.com")

	// Empty query falls back to default_domain and default_operator_url
	req := httptest.NewRequest(http.MethodGet, "/web/coordinators", nil)
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if payload["domain"] != "https://c1.example.com" || payload["default_domain"] != "https://c1.example.com" {
		t.Fatalf("unexpected domain fields: %+v", payload)
	}
	if payload["operator_url"] != "https://op.example.com" {
		t.Fatalf("unexpected operator_url fallback: %+v", payload)
	}

	// Explicit query overrides default_domain while keeping operator_url fallback if DNS yields none
	req2 := httptest.NewRequest(http.MethodGet, "/web/coordinators?domain=https://c2.example.com", nil)
	rec2 := httptest.NewRecorder()
	h(rec2, req2)
	var p2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &p2); err != nil {
		t.Fatalf("unmarshal override: %v", err)
	}
	if p2["domain"] != "https://c2.example.com" {
		t.Fatalf("expected explicit domain override, got %+v", p2["domain"])
	}
	servers, ok := p2["servers"].([]any)
	if !ok || len(servers) != 1 || servers[0] != "https://c2.example.com" {
		t.Fatalf("unexpected servers override: %+v", p2["servers"])
	}

	// Coordinators response sets defensive headers
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected coordinators X-Content-Type-Options nosniff, got %q", got)
	}
	if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Fatalf("expected coordinators Cross-Origin-Resource-Policy same-origin, got %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected coordinators Cache-Control no-store, got %q", got)
	}

	// HandleAssets sets security headers
	assetReq := httptest.NewRequest(http.MethodGet, "/web/", nil)
	assetRec := httptest.NewRecorder()
	HandleAssets("")(assetRec, assetReq)
	if assetRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /web/, got %d", assetRec.Code)
	}
	if got := assetRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options nosniff, got %q", got)
	}
	if got := assetRec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("expected X-Frame-Options DENY, got %q", got)
	}
	if got := assetRec.Header().Get("Referrer-Policy"); got != "strict-origin-when-cross-origin" {
		t.Fatalf("expected Referrer-Policy strict-origin-when-cross-origin, got %q", got)
	}
	if got := assetRec.Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin-allow-popups" {
		t.Fatalf("expected Cross-Origin-Opener-Policy same-origin-allow-popups, got %q", got)
	}
	if got := assetRec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Fatalf("expected Cross-Origin-Resource-Policy same-origin, got %q", got)
	}
	if got := assetRec.Header().Get("Permissions-Policy"); got != "camera=(), geolocation=(), microphone=()" {
		t.Fatalf("expected Permissions-Policy restriction, got %q", got)
	}
	if got := assetRec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("expected Cache-Control no-cache, got %q", got)
	}
	if got := assetRec.Header().Get("Vary"); !strings.Contains(got, "Accept-Encoding") {
		t.Fatalf("expected Vary to contain Accept-Encoding, got %q", got)
	}

	csp := assetRec.Header().Get("Content-Security-Policy")
	for _, forbidden := range []string{"'unsafe-inline'", "'unsafe-eval'"} {
		if strings.Contains(csp, forbidden) {
			t.Fatalf("CSP must not contain %s: %q", forbidden, csp)
		}
	}
	for _, required := range []string{
		"'wasm-unsafe-eval'",
		"style-src 'self'",
		"worker-src 'self'",
		"manifest-src 'self'",
		"object-src 'none'",
		"base-uri 'none'",
		"frame-ancestors 'none'",
		"trusted-types sshcast-worker",
		"require-trusted-types-for 'script'",
	} {
		if !strings.Contains(csp, required) {
			t.Fatalf("CSP missing required directive %q: %q", required, csp)
		}
	}
}

func TestWebVersionHeaderAndHeadWasm(t *testing.T) {
	ver := WebVersion()
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(ver) {
		t.Fatalf("expected 16-char lowercase hex WebVersion(), got %q", ver)
	}

	coordReq := httptest.NewRequest(http.MethodGet, "/web/coordinators", nil)
	coordRec := httptest.NewRecorder()
	HandleCoordinatorsWithDefaults("https://c1.example.com", "https://op.example.com")(coordRec, coordReq)
	if got := coordRec.Header().Get("X-Sshcast-Web-Version"); got != ver {
		t.Fatalf("coordinators X-Sshcast-Web-Version = %q, want %q", got, ver)
	}
	var payload map[string]any
	if err := json.Unmarshal(coordRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal coordinators payload: %v", err)
	}
	if payload["web_version"] != ver {
		t.Fatalf("coordinators JSON web_version = %v, want %q", payload["web_version"], ver)
	}

	handler := HandleAssets("")
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "/web/sshcast_wasm.wasm", nil)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s /web/sshcast_wasm.wasm status = %d, want 200", method, rec.Code)
		}
		if got := rec.Header().Get("X-Sshcast-Web-Version"); got != ver {
			t.Fatalf("%s /web/sshcast_wasm.wasm X-Sshcast-Web-Version = %q, want %q", method, got, ver)
		}
		if method == http.MethodHead && rec.Body.Len() != 0 {
			t.Fatalf("HEAD /web/sshcast_wasm.wasm returned %d body bytes, want 0", rec.Body.Len())
		}
	}
}

func TestHandleAssetsGzipParityAndStrictCSPCompliance(t *testing.T) {
	handler := HandleAssets("")
	assets := []struct {
		name        string
		reqPath     string
		contentType string
	}{
		{name: "index.html", reqPath: "/web/", contentType: "text/html"},
		{name: "styles.css", reqPath: "/web/styles.css", contentType: "text/css"},
		{name: "storage.js", reqPath: "/web/storage.js", contentType: "javascript"},
		{name: "app.js", reqPath: "/web/app.js", contentType: "javascript"},
		{name: "scrypt_worker.js", reqPath: "/web/scrypt_worker.js", contentType: "javascript"},
		{name: "keepalive_worker.js", reqPath: "/web/keepalive_worker.js", contentType: "javascript"},
		{name: "sw.js", reqPath: "/web/sw.js", contentType: "javascript"},
		{name: "manifest.webmanifest", reqPath: "/web/manifest.webmanifest", contentType: "application/manifest+json"},
		{name: "favicon.svg", reqPath: "/web/favicon.svg", contentType: "image/svg+xml"},
		{name: "sshcast_wasm.wasm", reqPath: "/web/sshcast_wasm.wasm", contentType: "application/wasm"},
	}

	var indexHTML string
	var manifestBytes []byte
	for _, asset := range assets {
		rawReq := httptest.NewRequest(http.MethodGet, asset.reqPath, nil)
		rawRec := httptest.NewRecorder()
		handler(rawRec, rawReq)
		if rawRec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d", asset.reqPath, rawRec.Code)
		}
		ct := rawRec.Header().Get("Content-Type")
		if ct == "" || !strings.Contains(strings.ToLower(ct), asset.contentType) {
			t.Fatalf("GET %s Content-Type = %q, want substring %q", asset.reqPath, ct, asset.contentType)
		}
		rawBytes := rawRec.Body.Bytes()
		if len(rawBytes) == 0 {
			t.Fatalf("GET %s returned empty body", asset.reqPath)
		}
		if asset.name == "index.html" {
			indexHTML = string(rawBytes)
		}
		if asset.name == "manifest.webmanifest" {
			manifestBytes = append([]byte(nil), rawBytes...)
		}

		gzReq := httptest.NewRequest(http.MethodGet, asset.reqPath, nil)
		gzReq.Header.Set("Accept-Encoding", "gzip, deflate, br")
		gzRec := httptest.NewRecorder()
		handler(gzRec, gzReq)
		if gzRec.Code != http.StatusOK {
			t.Fatalf("GET (gzip) %s status = %d", asset.reqPath, gzRec.Code)
		}
		if got := gzRec.Header().Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("GET (gzip) %s Content-Encoding = %q, want gzip", asset.reqPath, got)
		}
		gzReader, err := gzip.NewReader(bytes.NewReader(gzRec.Body.Bytes()))
		if err != nil {
			t.Fatalf("gzip.NewReader(%s): %v", asset.name, err)
		}
		unpacked, err := io.ReadAll(gzReader)
		_ = gzReader.Close()
		if err != nil {
			t.Fatalf("read gunzipped %s: %v", asset.name, err)
		}
		if !bytes.Equal(unpacked, rawBytes) {
			t.Fatalf("gunzipped %s (%d bytes) does not match raw asset (%d bytes)", asset.name, len(unpacked), len(rawBytes))
		}
	}

	// Verify PNG PWA icons are served cleanly.
	for _, iconPath := range []string{"/web/icon-192.png", "/web/icon-512.png", "/web/icon-maskable-512.png"} {
		req := httptest.NewRequest(http.MethodGet, iconPath, nil)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d", iconPath, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "image/png") {
			t.Fatalf("GET %s Content-Type = %q, want image/png", iconPath, ct)
		}
		if rec.Body.Len() < 100 {
			t.Fatalf("GET %s unexpectedly small (%d bytes)", iconPath, rec.Body.Len())
		}
	}

	// Validate manifest.webmanifest uses relative URLs so it works under both app.sshcast.net/ and */web/.
	var manifest struct {
		ID       string `json:"id"`
		StartURL string `json:"start_url"`
		Scope    string `json:"scope"`
		Icons    []struct {
			Src string `json:"src"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatalf("unmarshal manifest.webmanifest: %v", err)
	}
	if manifest.ID != "./" || manifest.StartURL != "./" || manifest.Scope != "./" {
		t.Fatalf("manifest URLs must be relative './', got id=%q start_url=%q scope=%q", manifest.ID, manifest.StartURL, manifest.Scope)
	}
	if len(manifest.Icons) == 0 {
		t.Fatalf("expected non-empty icons array in manifest.webmanifest")
	}
	for _, ic := range manifest.Icons {
		if !strings.HasPrefix(ic.Src, "./") {
			t.Fatalf("manifest icon src must be relative './', got %q", ic.Src)
		}
		iconReq := httptest.NewRequest(http.MethodGet, "/web/"+strings.TrimPrefix(ic.Src, "./"), nil)
		iconRec := httptest.NewRecorder()
		handler(iconRec, iconReq)
		if iconRec.Code != http.StatusOK {
			t.Fatalf("manifest icon %q returned status %d", ic.Src, iconRec.Code)
		}
	}

	lowerHTML := strings.ToLower(indexHTML)
	if strings.Contains(lowerHTML, "<style") {
		t.Fatalf("index.html must not contain <style> tags under strict CSP")
	}
	if regexp.MustCompile(`(?i)\bstyle\s*=`).MatchString(indexHTML) {
		t.Fatalf("index.html must not contain inline style= attributes under strict CSP")
	}
	scriptTagRe := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	matches := scriptTagRe.FindAllStringSubmatch(indexHTML, -1)
	if len(matches) == 0 {
		t.Fatalf("expected external <script> tags in index.html")
	}
	for _, m := range matches {
		attrs := m[1]
		body := strings.TrimSpace(m[2])
		if !strings.Contains(strings.ToLower(attrs), "src=") || body != "" {
			t.Fatalf("index.html must only use external <script src=...> tags with empty bodies, got: %q", m[0])
		}
	}
}
