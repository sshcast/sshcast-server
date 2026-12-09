package web

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"stingr.net/go/sshcast-proto/pkg/dns"
)

//go:embed assets/*
var embeddedAssets embed.FS

var assetsFS, _ = fs.Sub(embeddedAssets, "assets")

var embeddedWebVersion string

const workstationCSP = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self' data:; manifest-src 'self'; connect-src 'self' https: wss: http://localhost:* http://127.0.0.1:* http://[::1]:* ws://localhost:* ws://127.0.0.1:* ws://[::1]:*; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; trusted-types sshcast-worker; require-trusted-types-for 'script'"

var versionedAssetNames = []string{
	"index.html",
	"styles.css",
	"storage.js",
	"app.js",
	"scrypt_worker.js",
	"keepalive_worker.js",
	"sw.js",
	"sshcast_wasm.wasm",
}

func init() {
	h := sha256.New()
	for _, name := range versionedAssetNames {
		h.Write([]byte(name))
		h.Write([]byte{0})
		if b, err := fs.ReadFile(assetsFS, name); err == nil {
			h.Write(b)
		}
		h.Write([]byte{0})
	}
	embeddedWebVersion = hex.EncodeToString(h.Sum(nil)[:8])

	_ = mime.AddExtensionType(".wasm", "application/wasm")
	_ = mime.AddExtensionType(".css", "text/css; charset=utf-8")
	_ = mime.AddExtensionType(".js", "application/javascript; charset=utf-8")
	_ = mime.AddExtensionType(".webmanifest", "application/manifest+json; charset=utf-8")
	_ = mime.AddExtensionType(".svg", "image/svg+xml")
	_ = mime.AddExtensionType(".png", "image/png")
}

// WebVersion returns a short content hash of the embedded Browser Workstation UI and WASM assets.
func WebVersion() string {
	return embeddedWebVersion
}

// HandleCoordinators resolves _sshcast.<domain> DNS TXT coordinator records for the Browser Workstation UI.
func HandleCoordinators(w http.ResponseWriter, r *http.Request) {
	HandleCoordinatorsWithDefaults("", "").ServeHTTP(w, r)
}

// HandleCoordinatorsWithDefaults resolves _sshcast.<domain> DNS TXT records, falling back
// to defaultDomain and defaultOperatorURL when omitted by the request or DNS TXT records.
func HandleCoordinatorsWithDefaults(defaultDomain, defaultOperatorURL string) http.HandlerFunc {
	defDomain := strings.TrimSpace(defaultDomain)
	defOpURL := strings.TrimSpace(defaultOperatorURL)
	return func(w http.ResponseWriter, r *http.Request) {
		domain := strings.TrimSpace(r.URL.Query().Get("domain"))
		if domain == "" && defDomain != "" {
			domain = defDomain
		}
		var disc dns.SwarmDiscovery
		if domain != "" {
			disc = dns.ResolveSwarmDiscovery(r.Context(), []string{domain})
		}
		if disc.OperatorURL == "" && defOpURL != "" {
			disc.OperatorURL = defOpURL
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Sshcast-Web-Version", embeddedWebVersion)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":             true,
			"domain":         domain,
			"default_domain": defDomain,
			"servers":        disc.Servers,
			"operator_url":   disc.OperatorURL,
			"web_version":    embeddedWebVersion,
		})
	}
}

// HandleAssets returns an http.HandlerFunc serving the Browser Workstation Web App under /web/
// using http.ServeFile (when overlaid by baseDir on disk) and http.ServeFileFS (from embed.FS).
func HandleAssets(baseDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", workstationCSP)
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Add("Vary", "Accept-Encoding")
		rel := strings.TrimPrefix(r.URL.Path, "/web/")
		if baseDir != "" {
			diskPath := filepath.Join(baseDir, filepath.FromSlash(rel))
			if info, err := os.Stat(diskPath); err == nil && !info.IsDir() {
				http.ServeFile(w, r, diskPath)
				return
			}
		}

		w.Header().Set("X-Sshcast-Web-Version", embeddedWebVersion)
		name := rel
		if name == "" {
			name = "index.html"
		}
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			if _, err := fs.Stat(assetsFS, name+".gz"); err == nil {
				if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
					w.Header().Set("Content-Type", ct)
				}
				w.Header().Set("Content-Encoding", "gzip")
				http.ServeFileFS(w, r, assetsFS, name+".gz")
				return
			}
		}
		http.ServeFileFS(w, r, assetsFS, name)
	}
}
