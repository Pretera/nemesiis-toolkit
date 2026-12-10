package discover

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const shodanDefaultQuery = `product:"Microsoft-IIS" http.component:"asp.net"`

// ShodanConfig holds Shodan-specific options.
type ShodanConfig struct {
	APIKey  string
	Query   string // override; empty uses shodanDefaultQuery
	Country string // append country:XX filter
	Org     string // append org:"..." filter
	Net     string // append net:x.x.x.x/xx filter
	BaseURL string // override for testing; empty uses https://api.shodan.io
}

// shodanSearchResponse is the top-level Shodan /shodan/host/search response.
type shodanSearchResponse struct {
	Matches []shodanMatch `json:"matches"`
	Total   int           `json:"total"`
}

type shodanMatch struct {
	IP        json.Number       `json:"ip"`
	IPStr     string            `json:"ip_str"`
	Port      int               `json:"port"`
	Transport string            `json:"transport"`
	Product   string            `json:"product"`
	Version   string            `json:"version"`
	Data      string            `json:"data"`
	HTTP      *shodanHTTPBanner `json:"http,omitempty"`
	Hostnames []string          `json:"hostnames"`
	Org       string            `json:"org"`
}

type shodanHTTPBanner struct {
	Server     string            `json:"server"`
	Components map[string]any    `json:"components"`
	Headers    map[string]string `json:"headers"` // lowercase keys
}

// ShodanSearch queries the Shodan search API and returns results in the same
// EndpointResult format as active scanning. It does not contact any of the
// discovered hosts.
func ShodanSearch(cfg ShodanConfig) (*Result, error) {
	query := buildShodanQuery(cfg)

	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = "https://api.shodan.io"
	}

	u, _ := url.Parse(baseURL + "/shodan/host/search")
	q := u.Query()
	q.Set("key", cfg.APIKey)
	q.Set("query", query)
	u.RawQuery = q.Encode()

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(u.String())
	if err != nil {
		return nil, fmt.Errorf("shodan API request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading shodan response: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return nil, fmt.Errorf("shodan: invalid API key (HTTP 401)")
	case http.StatusTooManyRequests:
		return nil, fmt.Errorf("shodan: rate limit exceeded (HTTP 429) — wait and retry, or use a paid plan")
	}
	if resp.StatusCode != http.StatusOK {
		preview := string(body)
		if len(preview) > 200 {
			preview = preview[:200] + "..."
		}
		return nil, fmt.Errorf("shodan: HTTP %d: %s", resp.StatusCode, preview)
	}

	var sr shodanSearchResponse
	if err := json.Unmarshal(body, &sr); err != nil {
		return nil, fmt.Errorf("shodan: parsing response: %w", err)
	}

	return parseShodanResults(sr), nil
}

func buildShodanQuery(cfg ShodanConfig) string {
	query := cfg.Query
	if query == "" {
		query = shodanDefaultQuery
	}
	if cfg.Country != "" {
		query += " country:" + cfg.Country
	}
	if cfg.Org != "" {
		query += fmt.Sprintf(` org:"%s"`, cfg.Org)
	}
	if cfg.Net != "" {
		query += " net:" + cfg.Net
	}
	return query
}

func parseShodanResults(sr shodanSearchResponse) *Result {
	var endpoints []*EndpointResult
	for _, m := range sr.Matches {
		er := &EndpointResult{
			Host:     m.IPStr,
			Port:     fmt.Sprintf("%d", m.Port),
			Protocol: shodanProtocol(m),
			Source:   "shodan",
		}

		if len(m.Hostnames) > 0 {
			er.Host = m.Hostnames[0]
		}

		server := ""
		if m.HTTP != nil {
			server = m.HTTP.Server
		}
		if server == "" && m.Product != "" {
			server = m.Product
			if m.Version != "" {
				server += "/" + m.Version
			}
		}
		er.ServerHeader = server

		isIIS := false
		if match := reIISVersion.FindStringSubmatch(server); len(match) > 1 {
			isIIS = true
			er.IISVersion = match[1]
		}
		if !isIIS && strings.Contains(strings.ToLower(m.Product), "microsoft-iis") {
			isIIS = true
			er.IISVersion = m.Version
		}

		var aspIndicators []string

		if m.HTTP != nil {
			if xpb, ok := m.HTTP.Headers["x-powered-by"]; ok && strings.Contains(strings.ToLower(xpb), "asp.net") {
				aspIndicators = append(aspIndicators, "X-Powered-By: "+xpb)
			}
			if v, ok := m.HTTP.Headers["x-aspnet-version"]; ok && v != "" {
				aspIndicators = append(aspIndicators, "X-AspNet-Version: "+v)
			}
			if v, ok := m.HTTP.Headers["x-aspnetmvc-version"]; ok && v != "" {
				aspIndicators = append(aspIndicators, "X-AspNetMvc-Version: "+v)
			}
			if _, ok := m.HTTP.Components["ASP.NET"]; ok {
				aspIndicators = append(aspIndicators, "Shodan component: ASP.NET")
			}
		}

		if containsCaseInsensitive(m.Data, "ASP.NET_SessionId") {
			aspIndicators = append(aspIndicators, "Banner: ASP.NET_SessionId")
		}
		if containsCaseInsensitive(m.Data, ".ASPXAUTH") {
			aspIndicators = append(aspIndicators, "Banner: .ASPXAUTH")
		}

		er.ASPNETIndicators = aspIndicators

		switch {
		case isIIS && len(aspIndicators) > 0:
			er.Classification = "IIS with ASP.NET"
		case isIIS:
			er.Classification = "IIS only"
		default:
			er.Classification = "not IIS"
		}

		endpoints = append(endpoints, er)
	}

	r := &Result{Endpoints: endpoints}
	for _, e := range endpoints {
		if e.Classification == "IIS with ASP.NET" || e.Classification == "IIS only" {
			r.HasExposed = true
			break
		}
	}
	return r
}

func shodanProtocol(m shodanMatch) string {
	if m.Transport == "udp" {
		return "udp"
	}
	if m.Port == 443 || m.Port == 8443 {
		return "https"
	}
	return "http"
}

func containsCaseInsensitive(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}
