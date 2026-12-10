package discover

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseTargetHostname(t *testing.T) {
	targets := parseTarget("example.com", []string{"80", "443"})
	if len(targets) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(targets))
	}
	if targets[0].Host != "example.com" || targets[0].Port != "80" {
		t.Errorf("target[0] = %+v", targets[0])
	}
}

func TestParseTargetURL(t *testing.T) {
	targets := parseTarget("https://example.com:8443/path", []string{"80", "443"})
	if len(targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(targets))
	}
	if targets[0].Host != "example.com" || targets[0].Port != "8443" {
		t.Errorf("target = %+v", targets[0])
	}
}

func TestParseTargetURLDefaultPort(t *testing.T) {
	targets := parseTarget("http://example.com", []string{"80", "443"})
	if len(targets) != 1 || targets[0].Port != "80" {
		t.Errorf("expected port 80, got %+v", targets)
	}
	targets = parseTarget("https://example.com", []string{"80", "443"})
	if len(targets) != 1 || targets[0].Port != "443" {
		t.Errorf("expected port 443, got %+v", targets)
	}
}

func TestParseTargetIP(t *testing.T) {
	targets := parseTarget("192.168.1.1", []string{"80", "443"})
	if len(targets) != 2 {
		t.Fatalf("expected 2, got %d", len(targets))
	}
}

func TestParseTargetHostPort(t *testing.T) {
	targets := parseTarget("example.com:8080", []string{"80", "443"})
	if len(targets) != 1 || targets[0].Port != "8080" {
		t.Errorf("target = %+v", targets)
	}
}

func TestParseTargetCIDR(t *testing.T) {
	targets := parseTarget("10.0.0.0/30", []string{"80"})
	if len(targets) != 4 {
		t.Fatalf("expected 4 targets for /30, got %d", len(targets))
	}
}

func TestExpandCIDR(t *testing.T) {
	_, cidr, _ := net.ParseCIDR("10.0.0.0/30")
	targets := expandCIDR(cidr, []string{"80"})
	if len(targets) != 4 {
		t.Fatalf("expected 4, got %d", len(targets))
	}
	ips := make(map[string]bool)
	for _, tgt := range targets {
		ips[tgt.Host] = true
	}
	for _, want := range []string{"10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		if !ips[want] {
			t.Errorf("missing IP %s", want)
		}
	}
}

func TestProbeIISWithASPNET(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-Powered-By", "ASP.NET")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		http.SetCookie(w, &http.Cookie{Name: "ASP.NET_SessionId", Value: "abc123"})
		w.WriteHeader(200)
	}))
	defer srv.Close()

	host, port := splitHostPort(srv.URL)
	er := probe(host, port, "http", 5*time.Second)
	if er.Classification != "IIS with ASP.NET" {
		t.Errorf("classification = %q, want 'IIS with ASP.NET'", er.Classification)
	}
	if er.IISVersion != "10.0" {
		t.Errorf("IIS version = %q, want 10.0", er.IISVersion)
	}
	if len(er.ASPNETIndicators) < 3 {
		t.Errorf("expected >= 3 ASP.NET indicators, got %d: %v", len(er.ASPNETIndicators), er.ASPNETIndicators)
	}
}

func TestProbeIISOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/8.5")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	host, port := splitHostPort(srv.URL)
	er := probe(host, port, "http", 5*time.Second)
	if er.Classification != "IIS only" {
		t.Errorf("classification = %q, want 'IIS only'", er.Classification)
	}
}

func TestProbeNotIIS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	host, port := splitHostPort(srv.URL)
	er := probe(host, port, "http", 5*time.Second)
	if er.Classification != "not IIS" {
		t.Errorf("classification = %q, want 'not IIS'", er.Classification)
	}
}

func TestProbeUnreachable(t *testing.T) {
	er := probe("192.0.2.1", "1", "http", 1*time.Second)
	if er.Classification != "unreachable" {
		t.Errorf("classification = %q, want 'unreachable'", er.Classification)
	}
}

func TestProbeASPXAuthCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		http.SetCookie(w, &http.Cookie{Name: ".ASPXAUTH", Value: "token"})
		w.WriteHeader(200)
	}))
	defer srv.Close()

	host, port := splitHostPort(srv.URL)
	er := probe(host, port, "http", 5*time.Second)
	if er.Classification != "IIS with ASP.NET" {
		t.Errorf("classification = %q", er.Classification)
	}
	found := false
	for _, ind := range er.ASPNETIndicators {
		if strings.Contains(ind, ".ASPXAUTH") {
			found = true
		}
	}
	if !found {
		t.Error("missing .ASPXAUTH indicator")
	}
}

func TestProbeXAspNetMvcVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-AspNetMvc-Version", "5.2")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	host, port := splitHostPort(srv.URL)
	er := probe(host, port, "http", 5*time.Second)
	if er.Classification != "IIS with ASP.NET" {
		t.Errorf("classification = %q", er.Classification)
	}
}

func TestRunIntegration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-Powered-By", "ASP.NET")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	host, port := splitHostPort(srv.URL)
	targets := []Target{{Host: host, Port: port}}
	cfg := Config{
		Concurrency: 5,
		Timeout:     5 * time.Second,
	}
	result := Run(targets, cfg)
	if !result.HasExposed {
		t.Error("expected HasExposed = true")
	}
}

func TestOutputFormats(t *testing.T) {
	r := &Result{
		Endpoints: []*EndpointResult{
			{Host: "10.0.0.1", Port: "80", Protocol: "http", Classification: "IIS with ASP.NET", ServerHeader: "Microsoft-IIS/10.0", ASPNETIndicators: []string{"X-Powered-By: ASP.NET"}, StatusCode: 200},
			{Host: "10.0.0.2", Port: "80", Protocol: "http", Classification: "not IIS", ServerHeader: "nginx", StatusCode: 200},
		},
		HasExposed: true,
	}

	var buf bytes.Buffer
	WriteText(&buf, r)
	if !strings.Contains(buf.String(), "IIS with ASP.NET") {
		t.Error("text output missing classification")
	}
	if !strings.Contains(buf.String(), "Discovery cannot tell") {
		t.Error("text output missing disclaimer")
	}

	buf.Reset()
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "IIS with ASP.NET") {
		t.Error("JSON output missing classification")
	}

	buf.Reset()
	if err := WriteCSV(&buf, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "host") {
		t.Error("CSV output missing header")
	}
}

func TestMergeResultsReplacesPassive(t *testing.T) {
	passive := []*EndpointResult{
		{Host: "10.0.0.1", Port: "80", Protocol: "http", Classification: "IIS with ASP.NET", Source: "shodan"},
		{Host: "10.0.0.2", Port: "443", Protocol: "https", Classification: "IIS only", Source: "shodan"},
	}
	active := []*EndpointResult{
		{Host: "10.0.0.1", Port: "80", Protocol: "http", Classification: "IIS with ASP.NET", Source: ""},
		{Host: "10.0.0.1", Port: "80", Protocol: "https", Classification: "unreachable", Source: ""},
	}
	merged := MergeResults(passive, active)
	if len(merged) != 3 {
		t.Fatalf("expected 3 merged entries, got %d", len(merged))
	}
	for _, e := range merged {
		if e.Host == "10.0.0.1" && e.Port == "80" && e.Protocol == "http" && e.Source == "shodan" {
			t.Error("Shodan entry should have been replaced by active entry")
		}
	}
}

func TestTextOutputShodanActiveNotice(t *testing.T) {
	r := &Result{
		Endpoints: []*EndpointResult{
			{Host: "10.0.0.1", Port: "80", Protocol: "http", Classification: "IIS with ASP.NET", Source: "shodan"},
			{Host: "10.0.0.2", Port: "80", Protocol: "http", Classification: "IIS with ASP.NET", Source: ""},
		},
		HasExposed: true,
	}
	var buf bytes.Buffer
	WriteText(&buf, r)
	out := buf.String()
	if !strings.Contains(out, "active probing") {
		t.Error("mixed Shodan+active output should mention active probing")
	}
	if strings.Contains(out, "not contacted") {
		t.Error("mixed output should NOT say hosts were not contacted")
	}
}

func TestDeduplication(t *testing.T) {
	targets, err := ParseTargets([]string{"example.com", "example.com"}, "", []string{"80"})
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 {
		t.Errorf("expected 1 deduplicated target, got %d", len(targets))
	}
}

func splitHostPort(rawURL string) (string, string) {
	u, _ := strings.CutPrefix(rawURL, "http://")
	u, _ = strings.CutPrefix(u, "https://")
	host, port, _ := net.SplitHostPort(u)
	return host, port
}
