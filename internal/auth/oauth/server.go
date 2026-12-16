package oauth

import (
	"crypto/cipher"
	"embed"
	"html/template"
	"net/http"

	"golang.org/x/oauth2"
)

//go:embed templates/*
var assets embed.FS

var pages = template.Must(template.ParseFS(assets, "templates/*.html"))

func New(origin string, cfg oauth2.Config, vault cipher.AEAD) Server {
	return Server{origin: origin, cfg: cfg, vault: vault}
}

type AuthorizedHandler func(http.ResponseWriter, *http.Request, oauth2.TokenSource)

type Server struct {
	metadataTransport http.RoundTripper
	cfg               oauth2.Config
	vault             cipher.AEAD
	origin            string
}

func (h Server) Handler(next AuthorizedHandler) http.Handler {
	mux := http.NewServeMux()
	h.connectorRoutes(mux)
	public := http.NewServeMux()
	for route, name := range map[string]string{"GET /{$}": "index", "GET /privacy": "privacy", "GET /terms": "terms"} {
		public.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			pages.ExecuteTemplate(w, name+".html", h.origin)
		})
	}
	for file, contentType := range map[string]string{
		"site.css": "text/css; charset=utf-8",
		"logo.svg": "image/svg+xml",
		"logo.png": "image/png",
	} {
		public.HandleFunc("GET /"+file, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", contentType)
			data, err := assets.ReadFile("templates/" + file)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Write(data)
		})
	}
	mux.HandleFunc("GET /oauth/login", h.login)
	mux.HandleFunc("GET /oauth/callback", h.callback)
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) { h.authorizeMCP(w, r, next) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		if handler, pattern := public.Handler(r); pattern != "" {
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'")
			handler.ServeHTTP(w, r)
			return
		}
		if h.vault == nil || h.cfg.ClientID == "" || h.cfg.ClientSecret == "" || h.origin == "https://" {
			http.Error(w, "Hosted OAuth configuration incomplete", 503)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != h.origin && origin != "https://chatgpt.com" {
			http.Error(w, "Forbidden", 403)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
