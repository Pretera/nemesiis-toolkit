package discover

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fakeShodanServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	return httptest.NewServer(handler)
}

func TestShodanSearchIISWithASPNET(t *testing.T) {
	srv := fakeShodanServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") != "testkey" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"Invalid API key"}`))
			return
		}
		resp := shodanSearchResponse{
			Total: 1,
			Matches: []shodanMatch{
				{
					IPStr:     "10.0.0.1",
					Port:      443,
					Transport: "tcp",
					Product:   "Microsoft-IIS",
					Version:   "10.0",
					Data:      "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\nSet-Cookie: ASP.NET_SessionId=abc123\r\n",
					HTTP: &shodanHTTPBanner{
						Server: "Microsoft-IIS/10.0",
						Headers: map[string]string{
							"x-powered-by":     "ASP.NET",
							"x-aspnet-version": "4.0.30319",
						},
						Components: map[string]any{
							"ASP.NET": map[string]any{},
						},
					},
					Hostnames: []string{"web.example.com"},
					Org:       "Example Corp",
				},
			},
		}
		json.NewEncoder(w).Encode(resp)
	})
	defer srv.Close()

	result, err := ShodanSearch(ShodanConfig{
		APIKey:  "testkey",
		BaseURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Endpoints) != 1 {
		t.Fatalf("expected 1 endpoint, got %d", len(result.Endpoints))
	}

	ep := result.Endpoints[0]
	if ep.Host != "web.example.com" {
		t.Errorf("host = %q, want web.example.com", ep.Host)
	}
	if ep.Port != "443" {
		t.Errorf("port = %q, want 443", ep.Port)
	}
	if ep.Protocol != "https" {
		t.Errorf("protocol = %q, want https", ep.Protocol)
	}
	if ep.Classification != "IIS with ASP.NET" {
		t.Errorf("classification = %q, want 'IIS with ASP.NET'", ep.Classification)
	}
	if ep.IISVersion != "10.0" {
		t.Errorf("iis version = %q, want 10.0", ep.IISVersion)
	}
	if ep.Source != "shodan" {
		t.Errorf("source = %q, want shodan", ep.Source)
	}
	if !result.HasExposed {
		t.Error("HasExposed should be true")
	}

	wantIndicators := []string{"X-Powered-By", "X-AspNet-Version", "ASP.NET", "ASP.NET_SessionId"}
	for _, want := range wantIndicators {
		found := false
		for _, ind := range ep.ASPNETIndicators {
			if strings.Contains(ind, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing indicator containing %q in %v", want, ep.ASPNETIndicators)
		}
	}
}

func TestShodanSearchIISOnly(t *testing.T) {
	srv := fakeShodanServer(t, func(w http.ResponseWriter, r *http.Request) {
		resp := shodanSearchResponse{
			Total: 1,
			Matches: []shodanMatch{
				{
					IPStr:   "10.0.0.2",
					Port:    80,
					Product: "Microsoft-IIS",
					Version: "8.5",
					Data:    "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/8.5\r\n",
					HTTP: &shodanHTTPBanner{
						Server:  "Microsoft-IIS/8.5",
						Headers: map[string]string{},
					},
				},
			},
		}
		json.NewEncoder(w).Encode(resp)
	})
	defer srv.Close()

	result, err := ShodanSearch(ShodanConfig{APIKey: "key", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if result.Endpoints[0].Classification != "IIS only" {
		t.Errorf("classification = %q", result.Endpoints[0].Classification)
	}
}

func TestShodanSearchNotIIS(t *testing.T) {
	srv := fakeShodanServer(t, func(w http.ResponseWriter, r *http.Request) {
		resp := shodanSearchResponse{
			Total: 1,
			Matches: []shodanMatch{
				{
					IPStr:   "10.0.0.3",
					Port:    80,
					Product: "nginx",
					Version: "1.24.0",
					Data:    "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n",
					HTTP: &shodanHTTPBanner{
						Server:  "nginx/1.24.0",
						Headers: map[string]string{},
					},
				},
			},
		}
		json.NewEncoder(w).Encode(resp)
	})
	defer srv.Close()

	result, err := ShodanSearch(ShodanConfig{APIKey: "key", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if result.Endpoints[0].Classification != "not IIS" {
		t.Errorf("classification = %q", result.Endpoints[0].Classification)
	}
	if result.HasExposed {
		t.Error("HasExposed should be false for non-IIS")
	}
}

func TestShodanBadAPIKey(t *testing.T) {
	srv := fakeShodanServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		w.Write([]byte(`{"error":"Invalid API key"}`))
	})
	defer srv.Close()

	_, err := ShodanSearch(ShodanConfig{APIKey: "badkey", BaseURL: srv.URL})
	if err == nil {
		t.Fatal("expected error for bad API key")
	}
	if !strings.Contains(err.Error(), "invalid API key") {
		t.Errorf("error = %q, should mention invalid API key", err)
	}
}

func TestShodanRateLimit(t *testing.T) {
	srv := fakeShodanServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(429)
		w.Write([]byte(`{"error":"Rate limit reached"}`))
	})
	defer srv.Close()

	_, err := ShodanSearch(ShodanConfig{APIKey: "key", BaseURL: srv.URL})
	if err == nil {
		t.Fatal("expected error for rate limit")
	}
	if !strings.Contains(err.Error(), "rate limit") {
		t.Errorf("error = %q, should mention rate limit", err)
	}
}

func TestShodanEmptyResults(t *testing.T) {
	srv := fakeShodanServer(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(shodanSearchResponse{Total: 0})
	})
	defer srv.Close()

	result, err := ShodanSearch(ShodanConfig{APIKey: "key", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Endpoints) != 0 {
		t.Errorf("expected 0 endpoints, got %d", len(result.Endpoints))
	}
	if result.HasExposed {
		t.Error("HasExposed should be false")
	}
}

func TestBuildShodanQuery(t *testing.T) {
	tests := []struct {
		name string
		cfg  ShodanConfig
		want string
	}{
		{
			name: "default query",
			cfg:  ShodanConfig{},
			want: `product:"Microsoft-IIS" http.component:"asp.net"`,
		},
		{
			name: "custom query",
			cfg:  ShodanConfig{Query: "product:Apache"},
			want: "product:Apache",
		},
		{
			name: "with country",
			cfg:  ShodanConfig{Country: "US"},
			want: `product:"Microsoft-IIS" http.component:"asp.net" country:US`,
		},
		{
			name: "with org",
			cfg:  ShodanConfig{Org: "Acme Corp"},
			want: `product:"Microsoft-IIS" http.component:"asp.net" org:"Acme Corp"`,
		},
		{
			name: "with net",
			cfg:  ShodanConfig{Net: "10.0.0.0/8"},
			want: `product:"Microsoft-IIS" http.component:"asp.net" net:10.0.0.0/8`,
		},
		{
			name: "all filters",
			cfg:  ShodanConfig{Country: "GB", Org: "Example", Net: "192.168.0.0/16"},
			want: `product:"Microsoft-IIS" http.component:"asp.net" country:GB org:"Example" net:192.168.0.0/16`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildShodanQuery(tt.cfg)
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestShodanASPXAuthBanner(t *testing.T) {
	srv := fakeShodanServer(t, func(w http.ResponseWriter, r *http.Request) {
		resp := shodanSearchResponse{
			Total: 1,
			Matches: []shodanMatch{
				{
					IPStr:   "10.0.0.4",
					Port:    80,
					Product: "Microsoft-IIS",
					Version: "10.0",
					Data:    "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\nSet-Cookie: .ASPXAUTH=token\r\n",
					HTTP: &shodanHTTPBanner{
						Server:  "Microsoft-IIS/10.0",
						Headers: map[string]string{},
					},
				},
			},
		}
		json.NewEncoder(w).Encode(resp)
	})
	defer srv.Close()

	result, err := ShodanSearch(ShodanConfig{APIKey: "key", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ep := result.Endpoints[0]
	if ep.Classification != "IIS with ASP.NET" {
		t.Errorf("classification = %q, want 'IIS with ASP.NET'", ep.Classification)
	}
	found := false
	for _, ind := range ep.ASPNETIndicators {
		if strings.Contains(ind, ".ASPXAUTH") {
			found = true
		}
	}
	if !found {
		t.Errorf("missing .ASPXAUTH indicator in %v", ep.ASPNETIndicators)
	}
}

func TestShodanTextOutputShowsPassiveNotice(t *testing.T) {
	r := &Result{
		Endpoints: []*EndpointResult{
			{Host: "10.0.0.1", Port: "443", Protocol: "https", Classification: "IIS with ASP.NET", Source: "shodan"},
		},
		HasExposed: true,
	}
	var buf bytes.Buffer
	WriteText(&buf, r)
	output := buf.String()
	if !strings.Contains(output, "Source: Shodan (passive)") {
		t.Error("text output missing Shodan passive notice")
	}
	if !strings.Contains(output, "not contacted") {
		t.Error("text output missing 'not contacted' note")
	}
}

func TestShodanProtocolDetection(t *testing.T) {
	tests := []struct {
		port      int
		wantProto string
	}{
		{80, "http"},
		{443, "https"},
		{8443, "https"},
		{8080, "http"},
	}
	for _, tt := range tests {
		m := shodanMatch{Port: tt.port, Transport: "tcp"}
		got := shodanProtocol(m)
		if got != tt.wantProto {
			t.Errorf("port %d: protocol = %q, want %q", tt.port, got, tt.wantProto)
		}
	}
}

func TestShodanMultipleResults(t *testing.T) {
	srv := fakeShodanServer(t, func(w http.ResponseWriter, r *http.Request) {
		resp := shodanSearchResponse{
			Total: 3,
			Matches: []shodanMatch{
				{IPStr: "10.0.0.1", Port: 80, Product: "Microsoft-IIS", Version: "10.0", HTTP: &shodanHTTPBanner{Server: "Microsoft-IIS/10.0", Headers: map[string]string{"x-powered-by": "ASP.NET"}}},
				{IPStr: "10.0.0.2", Port: 443, Product: "Microsoft-IIS", Version: "8.5", HTTP: &shodanHTTPBanner{Server: "Microsoft-IIS/8.5", Headers: map[string]string{}}},
				{IPStr: "10.0.0.3", Port: 80, Product: "nginx", Version: "1.24", HTTP: &shodanHTTPBanner{Server: "nginx/1.24", Headers: map[string]string{}}},
			},
		}
		json.NewEncoder(w).Encode(resp)
	})
	defer srv.Close()

	result, err := ShodanSearch(ShodanConfig{APIKey: "key", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Endpoints) != 3 {
		t.Fatalf("expected 3 endpoints, got %d", len(result.Endpoints))
	}
	classifications := map[string]int{}
	for _, ep := range result.Endpoints {
		classifications[ep.Classification]++
	}
	if classifications["IIS with ASP.NET"] != 1 {
		t.Errorf("IIS with ASP.NET count = %d", classifications["IIS with ASP.NET"])
	}
	if classifications["IIS only"] != 1 {
		t.Errorf("IIS only count = %d", classifications["IIS only"])
	}
	if classifications["not IIS"] != 1 {
		t.Errorf("not IIS count = %d", classifications["not IIS"])
	}
}
