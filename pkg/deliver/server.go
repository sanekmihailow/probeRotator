package deliver

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	log "github.com/go-pkgz/lgr"
	"github.com/go-pkgz/rest"
	"github.com/go-pkgz/routegroup"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/history"
	"github.com/sanekmihailow/proberotator/pkg/store"
)

//go:generate moq -out mocks/cert_store.go -pkg mocks -skip-ensure -fmt goimports . CertStore

//go:generate moq -out mocks/history.go -pkg mocks -skip-ensure -fmt goimports . History

// History records agent fetches.
type History interface {
	Record(events ...history.Event) error
}

// CertStore reads issued certificates.
type CertStore interface {
	Load(name string) (bundle.Bundle, store.Meta, error)
}

// Server serves certificates to agents and metrics to prometheus.
//
//	GET /v1/certs/{name}  bundle as json, "Authorization: Bearer <token>" of an agent target of
//	                      the certificate, ETag is the fingerprint, If-None-Match answers 304
//	GET /v1/targets       yaml, how to install the certificates: the targets described in the config
//	                      for the agent with this token
//	GET /metrics          prometheus text format
//	GET /ping             liveness
type Server struct {
	Listen         string
	TLSCert        string // https when both TLSCert and TLSKey are set
	TLSKey         string
	AllowPlainHTTP bool // serve agents over plain http, e.g. behind a tls terminating proxy
	Certificates   []config.Certificate
	Store          CertStore
	Metrics        io.WriterTo
	History        History // optional, records certificates fetched by agents
	Version        string

	agents  map[string][]agentToken // certificate name -> agents allowed to fetch it
	targets []agentTarget
}

// agentTarget is an agent target of the config and the token of its agent.
type agentTarget struct {
	agentToken
	config.RemoteTarget
}

type agentToken struct {
	id    string
	token []byte
}

// Init reads agent tokens from env and checks the tls setup. It fails when an agent target
// has no token, or when agents would get private keys over plain http without opt-in.
func (s *Server) Init() error {
	s.agents, s.targets = map[string][]agentToken{}, nil
	var errs []error
	for _, c := range s.Certificates {
		for _, t := range c.Targets {
			if t.Transport != config.TransportAgent {
				continue
			}
			tok := os.Getenv(t.TokenEnv)
			if tok == "" {
				errs = append(errs, fmt.Errorf("%s: token env %s of agent %s is empty", c.Name, t.TokenEnv, t.AgentID))
				continue
			}
			if len(tok) < 16 {
				log.Printf("[WARN] %s: token of agent %s is shorter than 16 characters", c.Name, t.AgentID)
			}
			agent := agentToken{id: t.AgentID, token: []byte(tok)}
			s.agents[c.Name] = append(s.agents[c.Name], agent)
			s.targets = append(s.targets, agentTarget{agentToken: agent,
				RemoteTarget: config.RemoteTarget{Certificate: c.Name, Target: t.ID(), Config: t.Config}})
		}
	}
	tlsOn := s.TLSCert != "" && s.TLSKey != ""
	if (s.TLSCert == "") != (s.TLSKey == "") {
		errs = append(errs, errors.New("tls cert and key must be set together"))
	}
	if len(s.agents) > 0 && !tlsOn && !s.AllowPlainHTTP {
		errs = append(errs, errors.New("agents fetch private keys: set tls cert and key, or allow plain http explicitly"))
	}
	return errors.Join(errs...)
}

// Run serves until ctx is canceled. Call Init first.
func (s *Server) Run(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shCtx); err != nil {
			log.Printf("[WARN] http shutdown: %v", err)
		}
	}()

	var err error
	if s.TLSCert != "" && s.TLSKey != "" {
		log.Printf("[INFO] listening on https://%s", s.Listen)
		err = srv.ListenAndServeTLS(s.TLSCert, s.TLSKey)
	} else {
		log.Printf("[INFO] listening on http://%s", s.Listen)
		err = srv.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("http server: %w", err)
	}
	return nil
}

// Handler returns the http handler of the server.
func (s *Server) Handler() http.Handler {
	router := routegroup.New(http.NewServeMux())
	router.Use(rest.Recoverer(log.Default()), rest.RealIP, rest.Throttle(100), rest.SizeLimit(4096), rest.Ping,
		rest.AppInfo("proberotator", "sanekmihailow", s.Version))
	router.HandleFunc("GET /v1/certs/{name}", s.getCert)
	router.HandleFunc("GET /v1/targets", s.getTargets)
	router.HandleFunc("GET /metrics", s.getMetrics)
	return router
}

func (s *Server) getCert(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	agent, ok := s.authorize(name, r.Header.Get("Authorization"))
	if !ok {
		log.Printf("[DEBUG] %s: unauthorized request from %s, no agent of this certificate has the token", name, r.RemoteAddr)
		// the same answer for an unknown certificate, so tokens can't be used to probe names
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	b, _, err := s.Store.Load(name)
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "not issued yet", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("[ERROR] %s: failed to load for agent %s: %v", name, agent, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	etag := `"` + b.Fingerprint + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-store")
	if r.Header.Get("If-None-Match") == etag {
		log.Printf("[DEBUG] %s: agent %s already has fingerprint %s", name, agent, shortFP(b.Fingerprint))
		w.WriteHeader(http.StatusNotModified)
		return
	}
	log.Printf("[INFO] %s: agent %s from %s fetched fingerprint %s", name, agent, r.RemoteAddr, shortFP(b.Fingerprint))
	if s.History != nil {
		ev := history.Event{Cert: name, Action: history.ActionAgentFetched, Target: "agent:" + agent, Fingerprint: b.Fingerprint,
			NotAfter: b.NotAfter}
		if err := s.History.Record(ev); err != nil {
			log.Printf("[WARN] failed to record history: %v", err)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(b); err != nil {
		log.Printf("[WARN] %s: failed to send to agent %s: %v", name, agent, err)
	}
}

// getTargets sends the targets of the agent the token belongs to. Targets without an integration
// are described on the agent and left out.
func (s *Server) getTargets(w http.ResponseWriter, r *http.Request) {
	tok, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	var agent string
	var targets []config.RemoteTarget
	for _, t := range s.targets {
		if !bearer || tok == "" || subtle.ConstantTimeCompare(t.token, []byte(tok)) != 1 {
			continue
		}
		agent = t.id
		if t.Type != "" {
			targets = append(targets, t.RemoteTarget)
		}
	}
	if agent == "" {
		log.Printf("[DEBUG] unauthorized request for targets from %s", r.RemoteAddr)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	data, err := config.EncodeTargets(targets)
	if err != nil {
		log.Printf("[ERROR] failed to send targets to agent %s: %v", agent, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	log.Printf("[DEBUG] agent %s from %s got %d targets", agent, r.RemoteAddr, len(targets))
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := w.Write(data); err != nil {
		log.Printf("[WARN] failed to send targets to agent %s: %v", agent, err)
	}
}

// authorize returns the id of the agent whose token matches, comparing in constant time.
func (s *Server) authorize(name, header string) (string, bool) {
	tok, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || tok == "" {
		return "", false
	}
	for _, a := range s.agents[name] {
		if subtle.ConstantTimeCompare(a.token, []byte(tok)) == 1 {
			return a.id, true
		}
	}
	return "", false
}

func (s *Server) getMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	if s.Metrics == nil {
		return
	}
	if _, err := s.Metrics.WriteTo(w); err != nil {
		log.Printf("[WARN] failed to write metrics: %v", err)
	}
}
