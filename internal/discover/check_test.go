package discover

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func makeCheckEndpoint(srv *httptest.Server, classification string, iisVersion string, indicators []string) *EndpointResult {
	host, port := splitHostPort(srv.URL)
	return &EndpointResult{
		Host:             host,
		Port:             port,
		Protocol:         "http",
		Classification:   classification,
		ServerHeader:     fmt.Sprintf("Microsoft-IIS/%s", iisVersion),
		IISVersion:       iisVersion,
		ASPNETIndicators: indicators,
		StatusCode:       200,
	}
}

func TestCheckCookielessActive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.WriteHeader(200)
		fmt.Fprint(w, "<html>Default page</html>")
	}))
	defer srv.Close()

	ep := makeCheckEndpoint(srv, "IIS with ASP.NET", "10.0", []string{"X-Powered-By: ASP.NET"})
	RunChecks([]*EndpointResult{ep}, CheckConfig{Timeout: 5 * time.Second, Concurrency: 1})

	if ep.Check == nil {
		t.Fatal("Check is nil")
	}
	if !ep.Check.CookielessActive {
		t.Error("expected CookielessActive = true when server returns same 200 for /(S(test))/")
	}
	if ep.Check.RiskLevel != "HIGH" {
		t.Errorf("risk = %q, want HIGH", ep.Check.RiskLevel)
	}
}

func TestCheckCookielessRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		if strings.Contains(r.URL.Path, "(S(") {
			w.WriteHeader(404)
			fmt.Fprint(w, "Not Found")
			return
		}
		w.WriteHeader(200)
		fmt.Fprint(w, "<html>Default page</html>")
	}))
	defer srv.Close()

	ep := makeCheckEndpoint(srv, "IIS with ASP.NET", "10.0", []string{"X-Powered-By: ASP.NET"})
	RunChecks([]*EndpointResult{ep}, CheckConfig{Timeout: 5 * time.Second, Concurrency: 1})

	if ep.Check == nil {
		t.Fatal("Check is nil")
	}
	if ep.Check.CookielessActive {
		t.Error("expected CookielessActive = false when server returns 404")
	}
	if ep.Check.RiskLevel != "MEDIUM" {
		t.Errorf("risk = %q, want MEDIUM", ep.Check.RiskLevel)
	}
	if !strings.Contains(ep.Check.CookielessDetail, "rejected") {
		t.Errorf("detail = %q, want 'rejected' mention", ep.Check.CookielessDetail)
	}
}

func TestCheckOldIISHighRisk(t *testing.T) {
	for _, ver := range []string{"7.5", "8.0", "8.5"} {
		t.Run("IIS_"+ver, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Server", "Microsoft-IIS/"+ver)
				if strings.Contains(r.URL.Path, "(S(") {
					w.WriteHeader(404)
					return
				}
				w.WriteHeader(200)
			}))
			defer srv.Close()

			ep := makeCheckEndpoint(srv, "IIS with ASP.NET", ver, []string{"X-Powered-By: ASP.NET"})
			RunChecks([]*EndpointResult{ep}, CheckConfig{Timeout: 5 * time.Second, Concurrency: 1})

			if ep.Check.RiskLevel != "HIGH" {
				t.Errorf("IIS %s: risk = %q, want HIGH", ver, ep.Check.RiskLevel)
			}
		})
	}
}

func TestCheckDotNet2xHighRisk(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		if strings.Contains(r.URL.Path, "(S(") {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	ep := makeCheckEndpoint(srv, "IIS with ASP.NET", "10.0", []string{"X-AspNet-Version: 2.0.50727"})
	RunChecks([]*EndpointResult{ep}, CheckConfig{Timeout: 5 * time.Second, Concurrency: 1})

	if ep.Check.RiskLevel != "HIGH" {
		t.Errorf("risk = %q, want HIGH for .NET 2.0", ep.Check.RiskLevel)
	}
}

func TestCheckIISOnlyLowRisk(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	ep := makeCheckEndpoint(srv, "IIS only", "10.0", nil)
	RunChecks([]*EndpointResult{ep}, CheckConfig{Timeout: 5 * time.Second, Concurrency: 1})

	if ep.Check.RiskLevel != "LOW" {
		t.Errorf("risk = %q, want LOW for IIS only", ep.Check.RiskLevel)
	}
}

func TestCheckNotIIS(t *testing.T) {
	ep := &EndpointResult{
		Host:           "10.0.0.1",
		Port:           "80",
		Protocol:       "http",
		Classification: "not IIS",
		ServerHeader:   "nginx",
		StatusCode:     200,
	}
	RunChecks([]*EndpointResult{ep}, CheckConfig{Timeout: 5 * time.Second, Concurrency: 1})

	if ep.Check.RiskLevel != "N/A" {
		t.Errorf("risk = %q, want N/A for not IIS", ep.Check.RiskLevel)
	}
}

func TestCheckUnreachableEndpoint(t *testing.T) {
	ep := &EndpointResult{
		Host:           "10.0.0.1",
		Port:           "80",
		Protocol:       "http",
		Classification: "IIS with ASP.NET",
		Error:          "connection refused",
	}
	RunChecks([]*EndpointResult{ep}, CheckConfig{Timeout: 5 * time.Second, Concurrency: 1})

	if ep.Check.RiskLevel != "UNKNOWN" {
		t.Errorf("risk = %q, want UNKNOWN for unreachable", ep.Check.RiskLevel)
	}
}

func TestCheckErrorPageVersionDisclosure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		if strings.HasSuffix(r.URL.Path, ".aspx") && !strings.Contains(r.URL.Path, "(S(") {
			w.WriteHeader(500)
			fmt.Fprint(w, `<html><body>Server Error<br/>Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4682.0</body></html>`)
			return
		}
		if strings.Contains(r.URL.Path, "(S(") {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(200)
		fmt.Fprint(w, "<html>OK</html>")
	}))
	defer srv.Close()

	ep := makeCheckEndpoint(srv, "IIS with ASP.NET", "10.0", []string{"X-Powered-By: ASP.NET"})
	RunChecks([]*EndpointResult{ep}, CheckConfig{Timeout: 5 * time.Second, Concurrency: 1})

	if ep.Check.ErrorPageVersion == "" {
		t.Error("expected error page version to be extracted")
	}
	if !strings.Contains(ep.Check.ErrorPageVersion, "4.0") {
		t.Errorf("version = %q, want something with 4.0", ep.Check.ErrorPageVersion)
	}
}

func TestCheckTextOutputWithRisk(t *testing.T) {
	r := &Result{
		Endpoints: []*EndpointResult{
			{
				Host: "10.0.0.1", Port: "80", Protocol: "http",
				Classification: "IIS with ASP.NET",
				ServerHeader:   "Microsoft-IIS/10.0",
				StatusCode:     200,
				Check: &CheckResult{
					CookielessActive: true,
					RiskLevel:        "HIGH",
					RiskFactors:      []string{"cookieless sessions active"},
				},
			},
		},
		HasExposed: true,
	}

	var buf bytes.Buffer
	WriteText(&buf, r)
	out := buf.String()
	if !strings.Contains(out, "RISK") {
		t.Error("text output missing RISK header")
	}
	if !strings.Contains(out, "HIGH") {
		t.Error("text output missing HIGH risk level")
	}
	if !strings.Contains(out, "Risk levels are based") {
		t.Error("text output missing check disclaimer")
	}
}

func TestCheckCSVOutputWithRisk(t *testing.T) {
	r := &Result{
		Endpoints: []*EndpointResult{
			{
				Host: "10.0.0.1", Port: "80", Protocol: "http",
				Classification: "IIS with ASP.NET",
				StatusCode:     200,
				Check: &CheckResult{
					CookielessActive: true,
					RiskLevel:        "HIGH",
					RiskFactors:      []string{"cookieless sessions active"},
				},
			},
		},
		HasExposed: true,
	}

	var buf bytes.Buffer
	if err := WriteCSV(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "risk_level") {
		t.Error("CSV missing risk_level header")
	}
	if !strings.Contains(out, "HIGH") {
		t.Error("CSV missing HIGH value")
	}
	if !strings.Contains(out, "cookieless_active") {
		t.Error("CSV missing cookieless_active header")
	}
}

func TestCheckJSONOutputWithRisk(t *testing.T) {
	r := &Result{
		Endpoints: []*EndpointResult{
			{
				Host: "10.0.0.1", Port: "80", Protocol: "http",
				Classification: "IIS with ASP.NET",
				StatusCode:     200,
				Check: &CheckResult{
					CookielessActive: true,
					RiskLevel:        "HIGH",
					RiskFactors:      []string{"cookieless sessions active"},
				},
			},
		},
		HasExposed: true,
	}

	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, `"risk_level"`) {
		t.Error("JSON missing risk_level")
	}
	if !strings.Contains(out, `"cookieless_active"`) {
		t.Error("JSON missing cookieless_active")
	}
}

func TestStatusSimilar(t *testing.T) {
	tests := []struct {
		a, b int
		want bool
	}{
		{200, 200, true},
		{200, 201, true},
		{200, 301, false},
		{404, 404, true},
		{200, 404, false},
	}
	for _, tt := range tests {
		got := statusSimilar(tt.a, tt.b)
		if got != tt.want {
			t.Errorf("statusSimilar(%d, %d) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestLenSimilar(t *testing.T) {
	tests := []struct {
		a, b int
		want bool
	}{
		{100, 100, true},
		{100, 150, true},
		{100, 50, true},
		{100, 10, false},
		{0, 0, true},
		{100, 0, false},
	}
	for _, tt := range tests {
		got := lenSimilar(tt.a, tt.b)
		if got != tt.want {
			t.Errorf("lenSimilar(%d, %d) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}
