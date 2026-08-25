package pkihttp

import (
	"encoding/json"
	"fmt"
	"github.com/ali/go-0821/pki-lifecycle-service/internal/application/pkiservice"
	"github.com/ali/go-0821/pki-lifecycle-service/internal/domain/pki"
	"net/http"
	"time"
)

type Handler struct {
	svc              *pkiservice.Service
	started          time.Time
	requests, issues uint64
}

var requestSequence uint64

func New(s *pkiservice.Service) *Handler { return &Handler{svc: s, started: time.Now()} }
func (h *Handler) Routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", h.health)
	m.HandleFunc("GET /readyz", h.ready)
	m.HandleFunc("GET /metrics", h.metrics)
	m.HandleFunc("GET /api/v1/cas", h.cas)
	m.HandleFunc("POST /api/v1/cas", h.createCA)
	m.HandleFunc("GET /api/v1/templates", h.templates)
	m.HandleFunc("POST /api/v1/templates", h.createTemplate)
	m.HandleFunc("GET /api/v1/requests", h.requestsList)
	m.HandleFunc("POST /api/v1/requests", h.submit)
	m.HandleFunc("POST /api/v1/requests/{id}/approve", h.approve)
	m.HandleFunc("POST /api/v1/requests/{id}/reject", h.reject)
	m.HandleFunc("POST /api/v1/requests/{id}/issue", h.issue)
	m.HandleFunc("GET /api/v1/certificates", h.certs)
	m.HandleFunc("POST /api/v1/certificates/{id}/revoke", h.revoke)
	m.HandleFunc("GET /api/v1/ocsp/{serial}", h.ocsp)
	return requestID(m)
}
func (h *Handler) health(w http.ResponseWriter, _ *http.Request) {
	json.NewEncoder(w).Encode(map[string]any{"status": "ok", "uptime": time.Since(h.started).String()})
}
func (h *Handler) ready(w http.ResponseWriter, _ *http.Request) {
	write(w, 200, map[string]string{"status": "ready"})
}
func (h *Handler) metrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, "pki_requests_total %d\npki_issues_total %d\n", h.requests, h.issues)
}
func (h *Handler) cas(w http.ResponseWriter, r *http.Request) {
	x, e := h.svc.ListCAs(r.Context())
	if e != nil {
		errJSON(w, e)
		return
	}
	write(w, 200, map[string]any{"items": x, "count": len(x)})
}
func (h *Handler) createCA(w http.ResponseWriter, r *http.Request) {
	var x pki.CertificateAuthority
	if e := decode(r, &x); e != nil {
		errJSONStatus(w, e, 400)
		return
	}
	x, e := h.svc.CreateCA(r.Context(), x)
	if e != nil {
		errJSONStatus(w, e, 422)
		return
	}
	write(w, 201, x)
}
func (h *Handler) templates(w http.ResponseWriter, r *http.Request) {
	x, e := h.svc.ListTemplates(r.Context())
	if e != nil {
		errJSON(w, e)
		return
	}
	write(w, 200, map[string]any{"items": x, "count": len(x)})
}
func (h *Handler) createTemplate(w http.ResponseWriter, r *http.Request) {
	var x pki.CertificateTemplate
	if e := decode(r, &x); e != nil {
		errJSONStatus(w, e, 400)
		return
	}
	x, e := h.svc.CreateTemplate(r.Context(), x)
	if e != nil {
		errJSONStatus(w, e, 422)
		return
	}
	write(w, 201, x)
}
func (h *Handler) submit(w http.ResponseWriter, r *http.Request) {
	h.requests++
	var x pki.CertificateRequest
	if e := decode(r, &x); e != nil {
		errJSONStatus(w, e, 400)
		return
	}
	if x.IdempotencyKey == "" {
		x.IdempotencyKey = r.Header.Get("Idempotency-Key")
	}
	x, e := h.svc.Submit(r.Context(), x)
	if e != nil {
		errJSONStatus(w, e, 422)
		return
	}
	write(w, 202, x)
}
func (h *Handler) requestsList(w http.ResponseWriter, r *http.Request) {
	x, e := h.svc.Requests(r.Context())
	if e != nil {
		errJSON(w, e)
		return
	}
	write(w, 200, map[string]any{"items": x, "count": len(x)})
}
func (h *Handler) approve(w http.ResponseWriter, r *http.Request) {
	x, e := h.svc.Approve(r.Context(), r.PathValue("id"))
	if e != nil {
		errJSONStatus(w, e, 409)
		return
	}
	write(w, 200, x)
}
func (h *Handler) reject(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
	}
	if e := decode(r, &in); e != nil {
		errJSONStatus(w, e, 400)
		return
	}
	x, e := h.svc.Reject(r.Context(), r.PathValue("id"), in.Reason)
	if e != nil {
		errJSONStatus(w, e, 409)
		return
	}
	write(w, 200, x)
}
func (h *Handler) issue(w http.ResponseWriter, r *http.Request) {
	x, e := h.svc.Issue(r.Context(), r.PathValue("id"))
	if e != nil {
		errJSONStatus(w, e, 409)
		return
	}
	h.issues++
	write(w, 201, x)
}
func (h *Handler) certs(w http.ResponseWriter, r *http.Request) {
	x, e := h.svc.Certificates(r.Context())
	if e != nil {
		errJSON(w, e)
		return
	}
	write(w, 200, map[string]any{"items": x, "count": len(x)})
}
func (h *Handler) revoke(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
		Actor  string `json:"actor"`
	}
	if e := decode(r, &in); e != nil {
		errJSONStatus(w, e, 400)
		return
	}
	x, e := h.svc.Revoke(r.Context(), r.PathValue("id"), in.Reason, in.Actor)
	if e != nil {
		errJSONStatus(w, e, 409)
		return
	}
	write(w, 200, x)
}
func (h *Handler) ocsp(w http.ResponseWriter, r *http.Request) {
	x, e := h.svc.OCSP(r.Context(), r.PathValue("serial"))
	if e != nil {
		errJSONStatus(w, e, 404)
		return
	}
	write(w, 200, x)
}
func decode(r *http.Request, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(v)
}
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func errJSON(w http.ResponseWriter, e error) { errJSONStatus(w, e, 500) }
func errJSONStatus(w http.ResponseWriter, e error, status int) {
	write(w, status, map[string]any{"error": e.Error()})
}
func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if id == "" {
			requestSequence++
			id = fmt.Sprintf("req-%d", requestSequence)
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r)
	})
}
