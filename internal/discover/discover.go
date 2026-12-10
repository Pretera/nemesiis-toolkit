// Package discover finds where IIS and ASP.NET are exposed on the network.
package discover

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
)

type Config struct {
	Ports       []string
	Concurrency int
	Timeout     time.Duration
	RateLimit   float64 // requests per second; 0 = no limit
}

type Target struct {
	Host string
	Port string
}

type EndpointResult struct {
	Host             string       `json:"host"`
	Port             string       `json:"port"`
	Protocol         string       `json:"protocol"` // "http" or "https"
	Classification   string       `json:"classification"`
	ServerHeader     string       `json:"server_header,omitempty"`
	IISVersion       string       `json:"iis_version,omitempty"`
	ASPNETIndicators []string     `json:"aspnet_indicators,omitempty"`
	TLSInvalid       bool         `json:"tls_invalid,omitempty"`
	StatusCode       int          `json:"status_code,omitempty"`
	Error            string       `json:"error,omitempty"`
	Source           string       `json:"source,omitempty"` // "shodan" for passive results; empty for active
	Check            *CheckResult `json:"check,omitempty"`
}

type Result struct {
	Endpoints  []*EndpointResult `json:"endpoints"`
	HasExposed bool              `json:"has_exposed"`
}

var reIISVersion = regexp.MustCompile(`(?i)Microsoft-IIS/(\S+)`)

func Run(targets []Target, cfg Config) *Result {
	sem := make(chan struct{}, cfg.Concurrency)
	var mu sync.Mutex
	var results []*EndpointResult

	var ticker *time.Ticker
	if cfg.RateLimit > 0 {
		ticker = time.NewTicker(time.Duration(float64(time.Second) / cfg.RateLimit))
		defer ticker.Stop()
	}

	var wg sync.WaitGroup
	for _, t := range targets {
		for _, proto := range []string{"http", "https"} {
			wg.Add(1)
			go func(host, port, protocol string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				if ticker != nil {
					<-ticker.C
				}

				er := probe(host, port, protocol, cfg.Timeout)
				mu.Lock()
				results = append(results, er)
				mu.Unlock()
			}(t.Host, t.Port, proto)
		}
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].Host != results[j].Host {
			return results[i].Host < results[j].Host
		}
		if results[i].Port != results[j].Port {
			return results[i].Port < results[j].Port
		}
		return results[i].Protocol < results[j].Protocol
	})

	r := &Result{Endpoints: results}
	for _, e := range results {
		if e.Classification == "IIS with ASP.NET" || e.Classification == "IIS only" {
			r.HasExposed = true
			break
		}
	}
	return r
}

func probe(host, port, protocol string, timeout time.Duration) *EndpointResult {
	er := &EndpointResult{
		Host:     host,
		Port:     port,
		Protocol: protocol,
	}

	addr := net.JoinHostPort(host, port)
	u := fmt.Sprintf("%s://%s/", protocol, addr)

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: (&net.Dialer{
				Timeout: timeout,
			}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 0 && req.URL.Host != via[0].URL.Host {
				return http.ErrUseLastResponse
			}
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		er.Classification = "unreachable"
		er.Error = err.Error()
		return er
	}
	req.Header.Set("User-Agent", "nemesiis-toolkit/discover")

	resp, err := client.Do(req)
	if err != nil {
		er.Classification = "unreachable"
		er.Error = err.Error()
		if protocol == "https" {
			er.TLSInvalid = true
		}
		return er
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	er.StatusCode = resp.StatusCode

	if protocol == "https" && resp.TLS != nil {
		for _, cert := range resp.TLS.PeerCertificates {
			if err := cert.VerifyHostname(host); err != nil {
				er.TLSInvalid = true
				break
			}
		}
		if len(resp.TLS.PeerCertificates) == 0 {
			er.TLSInvalid = true
		}
	}

	server := resp.Header.Get("Server")
	er.ServerHeader = server
	isIIS := false
	if m := reIISVersion.FindStringSubmatch(server); len(m) > 1 {
		isIIS = true
		er.IISVersion = m[1]
	}

	var aspIndicators []string
	if xpb := resp.Header.Get("X-Powered-By"); strings.Contains(strings.ToLower(xpb), "asp.net") {
		aspIndicators = append(aspIndicators, "X-Powered-By: "+xpb)
	}
	if v := resp.Header.Get("X-AspNet-Version"); v != "" {
		aspIndicators = append(aspIndicators, "X-AspNet-Version: "+v)
	}
	if v := resp.Header.Get("X-AspNetMvc-Version"); v != "" {
		aspIndicators = append(aspIndicators, "X-AspNetMvc-Version: "+v)
	}
	for _, cookie := range resp.Cookies() {
		name := cookie.Name
		if name == "ASP.NET_SessionId" || name == ".ASPXAUTH" {
			aspIndicators = append(aspIndicators, "Cookie: "+name)
		}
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
	return er
}

func ParseTargets(args []string, file string, ports []string) ([]Target, error) {
	var rawTargets []string
	rawTargets = append(rawTargets, args...)

	if file == "-" {
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				rawTargets = append(rawTargets, line)
			}
		}
	} else if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				rawTargets = append(rawTargets, line)
			}
		}
	}

	if len(rawTargets) == 0 {
		return nil, fmt.Errorf("no targets specified")
	}

	var targets []Target
	seen := make(map[string]bool)

	for _, raw := range rawTargets {
		parsed := parseTarget(raw, ports)
		for _, t := range parsed {
			key := t.Host + ":" + t.Port
			if !seen[key] {
				seen[key] = true
				targets = append(targets, t)
			}
		}
	}
	return targets, nil
}

// ParseSingleTarget parses a single target string (host, host:port, or URL)
// and returns targets for common web ports. Used by the web UI.
func ParseSingleTarget(raw string) []Target {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		host := u.Hostname()
		port := u.Port()
		if port == "" {
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		return []Target{{Host: host, Port: port}}
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		return []Target{{Host: h, Port: p}}
	}
	return []Target{
		{Host: raw, Port: "80"},
		{Host: raw, Port: "443"},
	}
}

func parseTarget(raw string, defaultPorts []string) []Target {
	raw = strings.TrimSpace(raw)

	if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		host := u.Hostname()
		port := u.Port()
		if port == "" {
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		return []Target{{Host: host, Port: port}}
	}

	_, cidr, err := net.ParseCIDR(raw)
	if err == nil {
		return expandCIDR(cidr, defaultPorts)
	}

	host := raw
	if h, p, err := net.SplitHostPort(raw); err == nil {
		return []Target{{Host: h, Port: p}}
	}

	var targets []Target
	for _, p := range defaultPorts {
		targets = append(targets, Target{Host: host, Port: p})
	}
	return targets
}

func expandCIDR(cidr *net.IPNet, ports []string) []Target {
	var targets []Target
	for ip := cloneIP(cidr.IP.Mask(cidr.Mask)); cidr.Contains(ip); incIP(ip) {
		host := ip.String()
		for _, p := range ports {
			targets = append(targets, Target{Host: host, Port: p})
		}
	}
	return targets
}

func cloneIP(ip net.IP) net.IP {
	dup := make(net.IP, len(ip))
	copy(dup, ip)
	return dup
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// MergeResults replaces passive (Shodan) entries with active probe entries for
// the same host:port:protocol. Active entries that have no Shodan counterpart
// are appended.
func MergeResults(passive, active []*EndpointResult) []*EndpointResult {
	activeByKey := make(map[string]*EndpointResult)
	for _, e := range active {
		key := e.Host + ":" + e.Port + ":" + e.Protocol
		activeByKey[key] = e
	}

	replaced := make(map[string]bool)
	var merged []*EndpointResult
	for _, e := range passive {
		key := e.Host + ":" + e.Port + ":" + e.Protocol
		if ae, ok := activeByKey[key]; ok {
			merged = append(merged, ae)
			replaced[key] = true
		} else {
			merged = append(merged, e)
		}
	}
	for _, e := range active {
		key := e.Host + ":" + e.Port + ":" + e.Protocol
		if !replaced[key] {
			merged = append(merged, e)
		}
	}
	return merged
}

func WriteText(w io.Writer, r *Result) {
	hasShodan := false
	hasActive := false
	for _, e := range r.Endpoints {
		if e.Source == "shodan" {
			hasShodan = true
		} else if e.Source == "" && e.Classification != "" {
			hasActive = true
		}
	}

	if hasShodan && !hasActive {
		fmt.Fprintln(w, "Source: Shodan (passive). These hosts were not contacted.")
		fmt.Fprintln(w, "Run with -active to probe them (requires authorisation).")
		fmt.Fprintln(w)
	} else if hasShodan && hasActive {
		fmt.Fprintln(w, "Sources: Shodan (passive) + active probing.")
		fmt.Fprintln(w)
	}

	hasCheck := false
	for _, e := range r.Endpoints {
		if e.Check != nil {
			hasCheck = true
			break
		}
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if hasCheck {
		fmt.Fprintf(tw, "HOST\tPORT\tPROTO\tCLASSIFICATION\tRISK\tSERVER\tASP.NET INDICATORS\tRISK FACTORS\tSTATUS\n")
		fmt.Fprintf(tw, "----\t----\t-----\t--------------\t----\t------\t------------------\t------------\t------\n")
	} else {
		fmt.Fprintf(tw, "HOST\tPORT\tPROTO\tCLASSIFICATION\tSERVER\tASP.NET INDICATORS\tTLS INVALID\tSTATUS\n")
		fmt.Fprintf(tw, "----\t----\t-----\t--------------\t------\t------------------\t-----------\t------\n")
	}
	for _, e := range r.Endpoints {
		aspnet := strings.Join(e.ASPNETIndicators, "; ")
		status := ""
		if e.StatusCode > 0 {
			status = fmt.Sprintf("%d", e.StatusCode)
		}
		if e.Error != "" && status == "" {
			status = "error"
		}
		if hasCheck {
			risk := ""
			riskFactors := ""
			if e.Check != nil {
				risk = e.Check.RiskLevel
				riskFactors = strings.Join(e.Check.RiskFactors, "; ")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				e.Host, e.Port, e.Protocol, e.Classification,
				risk, e.ServerHeader, aspnet, riskFactors, status)
		} else {
			tlsInv := ""
			if e.TLSInvalid {
				tlsInv = "yes"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				e.Host, e.Port, e.Protocol, e.Classification,
				e.ServerHeader, aspnet, tlsInv, status)
		}
	}
	tw.Flush()

	fmt.Fprintln(w, "\nFor identification and patching only. Apply the Microsoft security update on")
	fmt.Fprintln(w, "every affected host and restart the server.")
	if !r.HasExposed {
		fmt.Fprintln(w, "\nNo IIS or ASP.NET endpoints detected.")
	} else if hasCheck {
		fmt.Fprintln(w, "\nRisk levels are based on observable signals only. HIGH means the published")
		fmt.Fprintln(w, "attack chain is likely reachable. Run Test-NemesIIS.ps1 on each IIS server")
		fmt.Fprintln(w, "for definitive patch status, then apply the December 2026 .NET Framework")
		fmt.Fprintln(w, "security update as instructed by Microsoft.")
	} else {
		fmt.Fprintln(w, "\nDiscovery cannot tell whether a host is patched. Run Test-NemesIIS.ps1 on")
		fmt.Fprintln(w, "each IIS server, then apply the December 2026 .NET Framework security update")
		fmt.Fprintln(w, "as instructed by Microsoft.")
	}
}

func WriteJSON(w io.Writer, r *Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func WriteCSV(w io.Writer, r *Result) error {
	cw := csv.NewWriter(w)
	defer cw.Flush()
	if err := cw.Write([]string{
		"host", "port", "protocol", "classification", "server_header",
		"iis_version", "aspnet_indicators", "tls_invalid", "status_code", "error", "source",
		"risk_level", "risk_factors", "cookieless_active",
	}); err != nil {
		return err
	}
	for _, e := range r.Endpoints {
		riskLevel, riskFactors, cookieless := "", "", ""
		if e.Check != nil {
			riskLevel = e.Check.RiskLevel
			riskFactors = strings.Join(e.Check.RiskFactors, "; ")
			cookieless = fmt.Sprintf("%v", e.Check.CookielessActive)
		}
		if err := cw.Write([]string{
			e.Host, e.Port, e.Protocol, e.Classification,
			e.ServerHeader, e.IISVersion,
			strings.Join(e.ASPNETIndicators, "; "),
			fmt.Sprintf("%v", e.TLSInvalid),
			fmt.Sprintf("%d", e.StatusCode), e.Error, e.Source,
			riskLevel, riskFactors, cookieless,
		}); err != nil {
			return err
		}
	}
	return nil
}
