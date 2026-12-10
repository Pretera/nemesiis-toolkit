package report

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func testdataPath(name string) string {
	return filepath.Join("..", "..", "testdata", name)
}

func TestLoadStateFile(t *testing.T) {
	sf, err := loadStateFile(testdataPath("state_check.json"))
	if err != nil {
		t.Fatal(err)
	}
	if sf.Tool != "Test-NemesIIS.ps1" {
		t.Errorf("Tool = %q, want Test-NemesIIS.ps1", sf.Tool)
	}
	if sf.Mode != "Check" {
		t.Errorf("Mode = %q, want Check", sf.Mode)
	}
	if sf.Cve != "CVE-2026-142748" {
		t.Errorf("Cve = %q", sf.Cve)
	}
}

func TestParseHostsArray(t *testing.T) {
	sf, err := loadStateFile(testdataPath("state_check.json"))
	if err != nil {
		t.Fatal(err)
	}
	hosts := parseHosts(sf.Hosts)
	if len(hosts) != 2 {
		t.Fatalf("expected 2 hosts, got %d", len(hosts))
	}
	if hosts[0].ComputerName != "WEB01" {
		t.Errorf("host[0] = %q, want WEB01", hosts[0].ComputerName)
	}
	if hosts[0].Verdict != "VULNERABLE" {
		t.Errorf("host[0] verdict = %q, want VULNERABLE", hosts[0].Verdict)
	}
}

func TestParseHostsSingleObject(t *testing.T) {
	sf, err := loadStateFile(testdataPath("state_single_object.json"))
	if err != nil {
		t.Fatal(err)
	}
	hosts := parseHosts(sf.Hosts)
	if len(hosts) != 1 {
		t.Fatalf("expected 1 host from single object, got %d", len(hosts))
	}
	if hosts[0].ComputerName != "WEB03" {
		t.Errorf("host = %q, want WEB03", hosts[0].ComputerName)
	}
	if hosts[0].Verdict != "PATCHED_RESTART_REQUIRED" {
		t.Errorf("verdict = %q", hosts[0].Verdict)
	}
}

func TestSingleObjectSystemWebAndApps(t *testing.T) {
	sf, err := loadStateFile(testdataPath("state_single_object.json"))
	if err != nil {
		t.Fatal(err)
	}
	hosts := parseHosts(sf.Hosts)
	if len(hosts) != 1 {
		t.Fatal("expected 1 host")
	}
	dlls := parseSystemWeb(hosts[0].SystemWeb)
	if len(dlls) != 1 {
		t.Fatalf("expected 1 SystemWeb entry from single object, got %d", len(dlls))
	}
	if dlls[0].Version != "4.7.4152.0" {
		t.Errorf("version = %q", dlls[0].Version)
	}

	apps := parseApps(hosts[0].Applications)
	if len(apps) != 1 {
		t.Fatalf("expected 1 app from single object, got %d", len(apps))
	}
	if !apps[0].LegacyPathHandling {
		t.Error("expected LegacyPathHandling = true")
	}
}

func TestSingleObjectFindings(t *testing.T) {
	sf, err := loadStateFile(testdataPath("state_single_object.json"))
	if err != nil {
		t.Fatal(err)
	}
	hosts := parseHosts(sf.Hosts)
	findings := parseFindings(hosts[0].Findings)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding from single string, got %d", len(findings))
	}
	if !strings.Contains(findings[0], "reboot") {
		t.Errorf("finding = %q", findings[0])
	}
}

func TestGenerateReport(t *testing.T) {
	r, err := Generate([]string{
		testdataPath("state_check.json"),
		testdataPath("state_verify.json"),
	})
	if err != nil {
		t.Fatal(err)
	}

	if r.TotalHosts != 2 {
		t.Errorf("TotalHosts = %d, want 2", r.TotalHosts)
	}

	web01 := findHost(r, "WEB01")
	if web01 == nil {
		t.Fatal("WEB01 not found")
	}
	if web01.BaselineVerdict != "VULNERABLE" {
		t.Errorf("WEB01 baseline = %q", web01.BaselineVerdict)
	}
	if web01.VerifyVerdict != "PROTECTED" {
		t.Errorf("WEB01 verify = %q", web01.VerifyVerdict)
	}
	if web01.NeedsAction {
		t.Error("WEB01 should not need action after verify")
	}

	web02 := findHost(r, "WEB02")
	if web02 == nil {
		t.Fatal("WEB02 not found")
	}
	if web02.VerifyVerdict != "" {
		t.Errorf("WEB02 should have no verify, got %q", web02.VerifyVerdict)
	}
	if web02.HuntIndicators != 2 {
		t.Errorf("WEB02 hunt indicators = %d, want 2", web02.HuntIndicators)
	}
}

func TestReportSingleObjectFile(t *testing.T) {
	r, err := Generate([]string{testdataPath("state_single_object.json")})
	if err != nil {
		t.Fatal(err)
	}
	if r.TotalHosts != 1 {
		t.Fatalf("TotalHosts = %d, want 1", r.TotalHosts)
	}
	web03 := r.Hosts[0]
	if web03.ComputerName != "WEB03" {
		t.Errorf("name = %q", web03.ComputerName)
	}
	if web03.BaselineVerdict != "PATCHED_RESTART_REQUIRED" {
		t.Errorf("verdict = %q", web03.BaselineVerdict)
	}
	if !web03.NeedsAction {
		t.Error("WEB03 should need action (restart required)")
	}
	if !web03.RestartNeeded {
		t.Error("WEB03 should have RestartNeeded=true")
	}
	if web03.LegacyAppCount != 1 {
		t.Errorf("LegacyAppCount = %d, want 1", web03.LegacyAppCount)
	}
}

func TestReportTotals(t *testing.T) {
	r, err := Generate([]string{
		testdataPath("state_check.json"),
		testdataPath("state_verify.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if r.Protected != 2 {
		t.Errorf("Protected = %d, want 2", r.Protected)
	}
	if r.NeedingAction != 0 {
		t.Errorf("NeedingAction = %d, want 0", r.NeedingAction)
	}
	if r.CompromiseIndicators != 1 {
		t.Errorf("CompromiseIndicators = %d, want 1", r.CompromiseIndicators)
	}
}

func TestDirectoryInput(t *testing.T) {
	r, err := Generate([]string{filepath.Join("..", "..", "testdata")})
	if err != nil {
		t.Fatal(err)
	}
	if r.TotalHosts < 2 {
		t.Errorf("expected at least 2 hosts from directory, got %d", r.TotalHosts)
	}
}

func TestOutputFormats(t *testing.T) {
	r, err := Generate([]string{testdataPath("state_check.json")})
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	WriteText(&buf, r)
	if !strings.Contains(buf.String(), "WEB01") {
		t.Error("text output missing WEB01")
	}
	if !strings.Contains(buf.String(), "Total:") {
		t.Error("text output missing totals")
	}

	buf.Reset()
	WriteMarkdown(&buf, r)
	if !strings.Contains(buf.String(), "|") {
		t.Error("markdown output missing table")
	}

	buf.Reset()
	if err := WriteCSV(&buf, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "computer_name") {
		t.Error("CSV output missing header")
	}

	buf.Reset()
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	var parsed Report
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("JSON output is not valid: %v", err)
	}
	if parsed.TotalHosts != r.TotalHosts {
		t.Errorf("JSON round-trip: TotalHosts = %d, want %d", parsed.TotalHosts, r.TotalHosts)
	}
}

func findHost(r *Report, name string) *HostSummary {
	for _, h := range r.Hosts {
		if h.ComputerName == name {
			return h
		}
	}
	return nil
}
