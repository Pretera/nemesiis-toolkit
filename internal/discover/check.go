package discover

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type CheckConfig struct {
	Timeout     time.Duration
	Concurrency int
}

type CheckResult struct {
	CookielessActive bool     `json:"cookieless_active"`
	CookielessDetail string   `json:"cookieless_detail,omitempty"`
	ErrorPageVersion string   `json:"error_page_version,omitempty"`
	RiskLevel        string   `json:"risk_level"`
	RiskFactors      []string `json:"risk_factors"`
}

var reAspNetVersionInBody = regexp.MustCompile(`(?i)Version[:\s]+(\d+\.\d+\.\d+[\.\d]*)`)
var reAspNetDetailedError = regexp.MustCompile(`(?i)(ASP\.NET|\.NET Framework)\s+Version[:\s]+(\d+[\.\d]*)`)
var reServerVersionInError = regexp.MustCompile(`(?i)Microsoft \.NET Framework Version[:\s]+(\d+[\.\d]*)`)

func RunChecks(endpoints []*EndpointResult, cfg CheckConfig) {
	for _, ep := range endpoints {
		if ep.Classification != "IIS with ASP.NET" && ep.Classification != "IIS only" {
			ep.Check = &CheckResult{RiskLevel: "N/A"}
			continue
		}
		if ep.Error != "" {
			ep.Check = &CheckResult{RiskLevel: "UNKNOWN", RiskFactors: []string{"host unreachable during active probe"}}
			continue
		}
		ep.Check = CheckEndpoint(ep, cfg.Timeout)
	}
}

// CheckEndpoint runs risk assessment probes against a single endpoint.
func CheckEndpoint(ep *EndpointResult, timeout time.Duration) *CheckResult {
	cr := &CheckResult{}
	baseURL := fmt.Sprintf("%s://%s/", ep.Protocol, net.JoinHostPort(ep.Host, ep.Port))
	client := makeCheckClient(timeout)

	baseStatus, baseLen := quickGet(client, baseURL, timeout)
	if baseStatus == 0 {
		cr.RiskLevel = "UNKNOWN"
		cr.RiskFactors = []string{"could not reach host during check"}
		return cr
	}

	cookielessURL := fmt.Sprintf("%s://%s/(S(test))/", ep.Protocol, net.JoinHostPort(ep.Host, ep.Port))
	sessStatus, sessLen := quickGet(client, cookielessURL, timeout)

	if sessStatus > 0 && sessStatus < 400 && statusSimilar(baseStatus, sessStatus) && lenSimilar(baseLen, sessLen) {
		cr.CookielessActive = true
		cr.CookielessDetail = fmt.Sprintf("/(S(test))/ returned %d (baseline %d) — cookieless sessions processed", sessStatus, baseStatus)
	} else if sessStatus >= 400 {
		cr.CookielessDetail = fmt.Sprintf("/(S(test))/ returned %d — cookieless sessions likely rejected", sessStatus)
	} else {
		cr.CookielessDetail = fmt.Sprintf("/(S(test))/ returned %d (baseline %d) — inconclusive", sessStatus, baseStatus)
	}

	slug := randomSlug()
	errorURL := fmt.Sprintf("%s://%s/%s.aspx", ep.Protocol, net.JoinHostPort(ep.Host, ep.Port), slug)
	_, _, errorBody := quickGetBody(client, errorURL, timeout)
	if errorBody != "" {
		if m := reServerVersionInError.FindStringSubmatch(errorBody); len(m) > 1 {
			cr.ErrorPageVersion = m[1]
		} else if m := reAspNetDetailedError.FindStringSubmatch(errorBody); len(m) > 2 {
			cr.ErrorPageVersion = m[2]
		}
	}

	cr.RiskFactors = assessRisk(ep, cr)
	cr.RiskLevel = computeRiskLevel(ep, cr)
	return cr
}

func assessRisk(ep *EndpointResult, cr *CheckResult) []string {
	var factors []string

	if ep.Classification == "IIS with ASP.NET" {
		factors = append(factors, "ASP.NET on .NET Framework confirmed")
	}

	if cr.CookielessActive {
		factors = append(factors, "cookieless sessions active — legacy path handling likely enabled (published chain reachable)")
	}

	for _, ind := range ep.ASPNETIndicators {
		if strings.Contains(ind, "X-AspNet-Version: 2.0") {
			factors = append(factors, ".NET 2.0 runtime (Framework 3.5) — oldest supported, often missed in patching")
			break
		}
		if strings.Contains(ind, "X-AspNet-Version: 4.0") {
			factors = append(factors, ".NET 4.x runtime — in scope for CVE-2026-142748")
			break
		}
	}

	switch ep.IISVersion {
	case "7.5":
		factors = append(factors, "IIS 7.5 (Windows Server 2008 R2) — end of extended support")
	case "8.0":
		factors = append(factors, "IIS 8.0 (Windows Server 2012) — end of extended support")
	case "8.5":
		factors = append(factors, "IIS 8.5 (Windows Server 2012 R2) — end of extended support")
	}

	if cr.ErrorPageVersion != "" {
		factors = append(factors, fmt.Sprintf("detailed error page reveals version %s — custom errors disabled", cr.ErrorPageVersion))
	}

	for _, ind := range ep.ASPNETIndicators {
		if strings.Contains(ind, "ASP.NET_SessionId") || strings.Contains(ind, ".ASPXAUTH") {
			factors = append(factors, "active session cookies — application is in use")
			break
		}
	}

	return factors
}

func computeRiskLevel(ep *EndpointResult, cr *CheckResult) string {
	if ep.Classification == "IIS only" {
		return "LOW"
	}
	if ep.Classification != "IIS with ASP.NET" {
		return "N/A"
	}

	if cr.CookielessActive {
		return "HIGH"
	}

	has2x := false
	for _, ind := range ep.ASPNETIndicators {
		if strings.Contains(ind, "X-AspNet-Version: 2.0") {
			has2x = true
		}
	}
	if has2x {
		return "HIGH"
	}

	switch ep.IISVersion {
	case "7.5", "8.0", "8.5":
		return "HIGH"
	}

	return "MEDIUM"
}

func makeCheckClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext:     (&net.Dialer{Timeout: timeout}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func quickGet(client *http.Client, url string, timeout time.Duration) (status int, bodyLen int) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, 0
	}
	req.Header.Set("User-Agent", "nemesiis-toolkit/check")
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	return resp.StatusCode, len(body)
}

func quickGetBody(client *http.Client, url string, timeout time.Duration) (int, int, string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, 0, ""
	}
	req.Header.Set("User-Agent", "nemesiis-toolkit/check")
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, ""
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	return resp.StatusCode, len(body), string(body)
}

func statusSimilar(a, b int) bool {
	return a/100 == b/100
}

func lenSimilar(a, b int) bool {
	if a == 0 && b == 0 {
		return true
	}
	if a == 0 || b == 0 {
		return false
	}
	ratio := float64(a) / float64(b)
	return ratio >= 0.5 && ratio <= 2.0
}

func randomSlug() string {
	b := make([]byte, 8)
	rand.Read(b)
	return fmt.Sprintf("ntcheck%x", b)
}

// WriteCheckReport writes a focused single-host risk assessment to w.
func WriteCheckReport(w io.Writer, ep *EndpointResult) {
	fmt.Fprintln(w, "")
	fmt.Fprintf(w, "  Target:          %s:%s (%s)\n", ep.Host, ep.Port, ep.Protocol)
	fmt.Fprintf(w, "  Server:          %s\n", ep.ServerHeader)
	fmt.Fprintf(w, "  Classification:  %s\n", ep.Classification)
	if len(ep.ASPNETIndicators) > 0 {
		fmt.Fprintf(w, "  ASP.NET:         %s\n", strings.Join(ep.ASPNETIndicators, "; "))
	}
	if ep.StatusCode > 0 {
		fmt.Fprintf(w, "  HTTP Status:     %d\n", ep.StatusCode)
	}
	if ep.TLSInvalid {
		fmt.Fprintf(w, "  TLS:             invalid certificate\n")
	}

	if ep.Check == nil {
		fmt.Fprintln(w, "\n  No risk assessment performed.")
		return
	}

	cr := ep.Check
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  Risk Assessment")
	fmt.Fprintln(w, "  ───────────────")
	fmt.Fprintf(w, "  Risk Level:      %s\n", cr.RiskLevel)
	if len(cr.RiskFactors) > 0 {
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "  Risk Factors:")
		for _, f := range cr.RiskFactors {
			fmt.Fprintf(w, "    • %s\n", f)
		}
	}

	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  Check Details")
	fmt.Fprintln(w, "  ─────────────")
	if cr.CookielessDetail != "" {
		fmt.Fprintf(w, "  Cookieless sessions:  %s\n", cr.CookielessDetail)
	}
	if cr.ErrorPageVersion != "" {
		fmt.Fprintf(w, "  Error page version:   %s\n", cr.ErrorPageVersion)
	} else {
		fmt.Fprintf(w, "  Error page version:   not disclosed\n")
	}

	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  For identification and patching only.")
	fmt.Fprintln(w, "")
	switch cr.RiskLevel {
	case "HIGH":
		fmt.Fprintln(w, "  ⚠ This host shows HIGH risk for CVE-2026-142748 (NemesIIS).")
		fmt.Fprintln(w, "  The published attack chain is likely reachable.")
	case "MEDIUM":
		fmt.Fprintln(w, "  This host shows MEDIUM risk for CVE-2026-142748 (NemesIIS).")
		fmt.Fprintln(w, "  ASP.NET is confirmed but no high-risk signals were observed remotely.")
	case "LOW":
		fmt.Fprintln(w, "  This host shows LOW risk — IIS is present but ASP.NET was not detected.")
	case "UNKNOWN":
		fmt.Fprintln(w, "  Risk could not be determined — the host was unreachable during checks.")
	default:
		fmt.Fprintln(w, "  This host does not appear to be running IIS.")
	}
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  Apply the December 2026 .NET Framework security update as instructed by")
	fmt.Fprintln(w, "  Microsoft and restart the server. Run Test-NemesIIS.ps1 for a definitive")
	fmt.Fprintln(w, "  patch verdict.")
	fmt.Fprintln(w, "")
}
