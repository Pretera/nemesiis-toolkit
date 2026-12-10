package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/pretera/nemesiis-toolkit/internal/discover"
)

type Server struct {
	Timeout time.Duration
}

type checkRequest struct {
	Target string `json:"target"`
}

type checkResponse struct {
	Host             string                `json:"host"`
	Port             string                `json:"port"`
	Protocol         string                `json:"protocol"`
	Classification   string                `json:"classification"`
	ServerHeader     string                `json:"server_header"`
	IISVersion       string                `json:"iis_version"`
	ASPNETIndicators []string              `json:"aspnet_indicators"`
	StatusCode       int                   `json:"status_code"`
	TLSInvalid       bool                  `json:"tls_invalid"`
	Error            string                `json:"error,omitempty"`
	Check            *discover.CheckResult `json:"check,omitempty"`
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/check", s.handleCheck)
	return mux
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, indexHTML)
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req checkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target is required"})
		return
	}

	targets := discover.ParseSingleTarget(target)
	if len(targets) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not parse target"})
		return
	}

	timeout := s.Timeout
	if timeout == 0 {
		timeout = 8 * time.Second
	}

	cfg := discover.Config{
		Concurrency: 4,
		Timeout:     timeout,
	}
	result := discover.Run(targets, cfg)

	var best *discover.EndpointResult
	for _, ep := range result.Endpoints {
		if ep.Classification == "IIS with ASP.NET" {
			best = ep
			break
		}
	}
	if best == nil {
		for _, ep := range result.Endpoints {
			if ep.Classification == "IIS only" {
				best = ep
				break
			}
		}
	}
	if best == nil {
		for _, ep := range result.Endpoints {
			if ep.Classification != "unreachable" {
				best = ep
				break
			}
		}
	}
	if best == nil && len(result.Endpoints) > 0 {
		best = result.Endpoints[0]
	}

	if best == nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": "no results"})
		return
	}

	if best.Classification == "IIS with ASP.NET" || best.Classification == "IIS only" {
		if best.Error == "" {
			best.Check = discover.CheckEndpoint(best, timeout)
		} else {
			best.Check = &discover.CheckResult{
				RiskLevel:   "UNKNOWN",
				RiskFactors: []string{"host unreachable during check"},
			}
		}
	}

	resp := checkResponse{
		Host:             best.Host,
		Port:             best.Port,
		Protocol:         best.Protocol,
		Classification:   best.Classification,
		ServerHeader:     best.ServerHeader,
		IISVersion:       best.IISVersion,
		ASPNETIndicators: best.ASPNETIndicators,
		StatusCode:       best.StatusCode,
		TLSInvalid:       best.TLSInvalid,
		Error:            best.Error,
		Check:            best.Check,
	}

	writeJSON(w, http.StatusOK, resp)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
