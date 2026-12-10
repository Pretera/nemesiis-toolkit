package hunt

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIndicators(t *testing.T) {
	tests := []struct {
		name     string
		stem     string
		url      string
		method   string
		wantIDs  []string
		wantNone bool
	}{
		{
			name:    "WinSxS ASPX match",
			stem:    "/WinSxS/x86_webengine4_31bf3856ad364e35_4.0.10011.0/test.aspx",
			url:     "/WinSxS/x86_webengine4_31bf3856ad364e35_4.0.10011.0/test.aspx",
			method:  "GET",
			wantIDs: []string{"WINSXS_ASPX"},
		},
		{
			name:     "WinSxS without ASPX — no match",
			stem:     "/WinSxS/something/file.html",
			url:      "/WinSxS/something/file.html",
			method:   "GET",
			wantNone: true,
		},
		{
			name:     "Normal ASPX — no match",
			stem:     "/app/page.aspx",
			url:      "/app/page.aspx",
			method:   "GET",
			wantNone: true,
		},
		{
			name:    "Path traversal three segments",
			stem:    "/app/.../.../.../secret.aspx",
			url:     "/app/.../.../.../secret.aspx",
			method:  "GET",
			wantIDs: []string{"PATH_TRAVERSAL"},
		},
		{
			name:     "Path traversal only two segments — no match",
			stem:     "/app/.../.../secret.aspx",
			url:      "/app/.../.../secret.aspx",
			method:   "GET",
			wantNone: true,
		},
		{
			name:     "Normal dotdot — no match",
			stem:     "/app/../../etc/passwd",
			url:      "/app/../../etc/passwd",
			method:   "GET",
			wantNone: true,
		},
		{
			name:    "Long URI with dots",
			stem:    "/" + strings.Repeat("a", 240) + "....payload",
			url:     "/" + strings.Repeat("a", 240) + "....payload",
			method:  "GET",
			wantIDs: []string{"LONG_URI_DOTS"},
		},
		{
			name:     "Long URI without dots — no match",
			stem:     "/" + strings.Repeat("a", 260),
			url:      "/" + strings.Repeat("a", 260),
			method:   "GET",
			wantNone: true,
		},
		{
			name:     "Short URI with dots — no match",
			stem:     "/short...dots",
			url:      "/short...dots",
			method:   "GET",
			wantNone: true,
		},
		{
			name:    "Unicode 201D percent-encoded",
			stem:    "/page.aspx",
			url:     "/page.aspx?foo=%E2%80%9D",
			method:  "GET",
			wantIDs: []string{"UNICODE_SMUGGLE"},
		},
		{
			name:    "Unicode 201D IIS-encoded",
			stem:    "/page.aspx",
			url:     "/page.aspx?bar=%u201D",
			method:  "GET",
			wantIDs: []string{"UNICODE_SMUGGLE"},
		},
		{
			name:    "Unicode 2028 percent-encoded",
			stem:    "/page.aspx",
			url:     "/page.aspx?baz=%E2%80%A8",
			method:  "GET",
			wantIDs: []string{"UNICODE_SMUGGLE"},
		},
		{
			name:    "Unicode 201D raw character",
			stem:    "/page”.aspx",
			url:     "/page”.aspx",
			method:  "GET",
			wantIDs: []string{"UNICODE_SMUGGLE"},
		},
		{
			name:    "Unicode 2028 raw character",
			stem:    "/page .aspx",
			url:     "/page .aspx",
			method:  "GET",
			wantIDs: []string{"UNICODE_SMUGGLE"},
		},
		{
			name:     "Normal URL — no unicode match",
			stem:     "/page.aspx",
			url:      "/page.aspx?id=123",
			method:   "GET",
			wantNone: true,
		},
		{
			name:    "Drop file GET",
			stem:    "/o_abc123.txt",
			url:     "/o_abc123.txt",
			method:  "GET",
			wantIDs: []string{"DROP_FILE_GET"},
		},
		{
			name:     "Drop file POST — no match",
			stem:     "/o_abc123.txt",
			url:      "/o_abc123.txt",
			method:   "POST",
			wantNone: true,
		},
		{
			name:     "Drop file wrong pattern — no match",
			stem:     "/o_abc12.txt",
			url:      "/o_abc12.txt",
			method:   "GET",
			wantNone: true,
		},
		{
			name:     "Drop file uppercase — no match",
			stem:     "/o_ABCDEF.txt",
			url:      "/o_ABCDEF.txt",
			method:   "GET",
			wantNone: true,
		},
		{
			name:    "NEMESIIS-RCE marker",
			stem:    "/app.aspx",
			url:     "/app.aspx?NEMESIIS-RCE",
			method:  "GET",
			wantIDs: []string{"NEMESIIS_MARKER"},
		},
		{
			name:    "NEMESIIS-CMD-BEGIN marker",
			stem:    "/app.aspx",
			url:     "/app.aspx?NEMESIIS-CMD-BEGIN",
			method:  "GET",
			wantIDs: []string{"NEMESIIS_MARKER"},
		},
		{
			name:    "NEMESIIS-CMD-END marker",
			stem:    "/app.aspx",
			url:     "/app.aspx?NEMESIIS-CMD-END",
			method:  "GET",
			wantIDs: []string{"NEMESIIS_MARKER"},
		},
		{
			name:     "Partial NEMESIIS — no match",
			stem:     "/app.aspx",
			url:      "/app.aspx?NEMESIIS",
			method:   "GET",
			wantNone: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkLine(tt.stem, tt.url, tt.method)
			if tt.wantNone {
				if len(got) != 0 {
					t.Errorf("expected no matches, got %v", got)
				}
				return
			}
			for _, want := range tt.wantIDs {
				found := false
				for _, g := range got {
					if g == want {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("expected indicator %s, got %v", want, got)
				}
			}
		})
	}
}

func TestCookielessCombo(t *testing.T) {
	tests := []struct {
		name    string
		stem    string
		hasSess bool
	}{
		{"X token", "/(X(abc123))/page.aspx", true},
		{"S token", "/(S(abc123))/page.aspx", true},
		{"normal URL", "/page.aspx", false},
		{"similar but not session", "/(A(abc123))/page.aspx", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hasCookielessSession(tt.stem)
			if got != tt.hasSess {
				t.Errorf("hasCookielessSession(%q) = %v, want %v", tt.stem, got, tt.hasSess)
			}
		})
	}
}

func TestCookielessComboOnlyWithOtherIndicator(t *testing.T) {
	stem := "/(S(abc123))/normal.aspx"
	url := stem
	matched := checkLine(stem, url, "GET")
	if hasCookielessSession(stem) && len(matched) > 0 {
		matched = append(matched, "COOKIELESS_COMBO")
	}
	for _, m := range matched {
		if m == "COOKIELESS_COMBO" {
			t.Error("COOKIELESS_COMBO should not fire when no other indicator matches")
		}
	}

	stem2 := "/(S(abc123))/WinSxS/evil.aspx"
	url2 := stem2
	matched2 := checkLine(stem2, url2, "GET")
	if hasCookielessSession(stem2) && len(matched2) > 0 {
		matched2 = append(matched2, "COOKIELESS_COMBO")
	}
	foundCombo := false
	for _, m := range matched2 {
		if m == "COOKIELESS_COMBO" {
			foundCombo = true
		}
	}
	if !foundCombo {
		t.Error("COOKIELESS_COMBO should fire when cookieless token combined with WINSXS_ASPX")
	}
}

func TestParseFieldsDirective(t *testing.T) {
	line := "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status"
	idx := parseFieldsDirective(line)
	if idx["date"] != 0 {
		t.Errorf("date index = %d, want 0", idx["date"])
	}
	if idx["c-ip"] != 8 {
		t.Errorf("c-ip index = %d, want 8", idx["c-ip"])
	}
	if idx["cs(User-Agent)"] != 9 {
		t.Errorf("cs(User-Agent) index = %d, want 9", idx["cs(User-Agent)"])
	}
}

func TestParseW3CTimestamp(t *testing.T) {
	ts := parseW3CTimestamp("2026-12-09", "10:00:00")
	want := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	if !ts.Equal(want) {
		t.Errorf("got %v, want %v", ts, want)
	}

	empty := parseW3CTimestamp("-", "-")
	if !empty.IsZero() {
		t.Errorf("expected zero time for missing fields, got %v", empty)
	}
}

func TestBasicLogFile(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "w3c_basic.log")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Skip("testdata not found")
	}
	result, err := Run([]string{path}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if !result.HasFindings {
		t.Fatal("expected findings in basic log")
	}
	if result.TotalFiles != 1 {
		t.Errorf("TotalFiles = %d, want 1", result.TotalFiles)
	}

	indicatorHit := make(map[string]bool)
	for _, m := range result.Matches {
		indicatorHit[m.IndicatorID] = true
	}

	wantIndicators := []string{"WINSXS_ASPX", "PATH_TRAVERSAL", "UNICODE_SMUGGLE", "DROP_FILE_GET", "NEMESIIS_MARKER", "COOKIELESS_COMBO", "WINSXS_CORRELATION"}
	for _, id := range wantIndicators {
		if !indicatorHit[id] {
			t.Errorf("expected indicator %s to match", id)
		}
	}
}

func TestChangingFieldsLog(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "w3c_changing_fields.log")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Skip("testdata not found")
	}
	result, err := Run([]string{path}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if !result.HasFindings {
		t.Fatal("expected findings in changing-fields log")
	}

	winsxsHit := false
	nemesiisHit := false
	for _, m := range result.Matches {
		if m.IndicatorID == "WINSXS_ASPX" {
			winsxsHit = true
		}
		if m.IndicatorID == "NEMESIIS_MARKER" {
			nemesiisHit = true
			if m.UserAgent != "-" {
				t.Errorf("expected empty UA (-) for NEMESIIS marker after field change, got %q", m.UserAgent)
			}
		}
	}
	if !winsxsHit {
		t.Error("expected WINSXS_ASPX match in first section")
	}
	if !nemesiisHit {
		t.Error("expected NEMESIIS_MARKER match in second section")
	}
}

func TestGzipLog(t *testing.T) {
	dir := t.TempDir()
	gzPath := filepath.Join(dir, "test.log.gz")

	content := `#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query cs(User-Agent) sc-status
2026-12-09 15:00:00 10.0.0.1 GET /WinSxS/evil.aspx - Mozilla/5.0 404
2026-12-09 15:00:01 10.0.0.1 GET / - Mozilla/5.0 200
`
	f, err := os.Create(gzPath)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	gw.Write([]byte(content))
	gw.Close()
	f.Close()

	result, err := Run([]string{gzPath}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if !result.HasFindings {
		t.Fatal("expected findings in gzip log")
	}
	if result.Matches[0].IndicatorID != "WINSXS_ASPX" {
		t.Errorf("expected WINSXS_ASPX, got %s", result.Matches[0].IndicatorID)
	}
}

func TestSinceUntilFilter(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "w3c_basic.log")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Skip("testdata not found")
	}

	since := time.Date(2026, 12, 9, 10, 4, 0, 0, time.UTC)
	until := time.Date(2026, 12, 9, 10, 4, 3, 0, time.UTC)
	result, err := Run([]string{path}, Config{Since: since, Until: until})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range result.Matches {
		if m.IndicatorID != "NEMESIIS_MARKER" {
			t.Errorf("with time filter only NEMESIIS_MARKER expected, got %s", m.IndicatorID)
		}
	}
}

func TestMaxSamples(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "w3c_basic.log")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Skip("testdata not found")
	}
	result, err := Run([]string{path}, Config{MaxSamples: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range result.ByIndicator {
		if len(s.Samples) > 1 {
			t.Errorf("indicator %s has %d samples, expected at most 1", s.ID, len(s.Samples))
		}
	}
}

func TestEmptyUASeverity(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "w3c_basic.log")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Skip("testdata not found")
	}
	result, err := Run([]string{path}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range result.Matches {
		if m.IndicatorID == "DROP_FILE_GET" && m.EmptyUA {
			if m.Severity != "elevated" {
				t.Errorf("expected elevated severity for empty UA, got %s", m.Severity)
			}
			return
		}
	}
	t.Error("did not find DROP_FILE_GET match with empty UA")
}

func TestCorrelation(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "w3c_basic.log")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Skip("testdata not found")
	}
	result, err := Run([]string{path}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range result.Matches {
		if m.IndicatorID == "WINSXS_CORRELATION" && m.ClientIP == "10.0.0.9" {
			found = true
		}
	}
	if !found {
		t.Error("expected WINSXS_CORRELATION for IP 10.0.0.9")
	}
}

func TestOutputFormats(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "w3c_basic.log")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Skip("testdata not found")
	}
	result, err := Run([]string{path}, Config{MaxSamples: 2})
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	WriteText(&buf, result)
	if !strings.Contains(buf.String(), "By Indicator") {
		t.Error("text output missing indicator summary")
	}

	buf.Reset()
	if err := WriteJSON(&buf, result); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "WINSXS_ASPX") {
		t.Error("JSON output missing indicator")
	}

	buf.Reset()
	if err := WriteCSV(&buf, result); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "indicator_id") {
		t.Error("CSV output missing header")
	}
}

func TestDirectoryRecursion(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	os.MkdirAll(sub, 0o755)

	content := `#Fields: date time c-ip cs-method cs-uri-stem sc-status
2026-12-09 15:00:00 10.0.0.1 GET /o_aaaaaa.txt 200
`
	os.WriteFile(filepath.Join(sub, "access.log"), []byte(content), 0o644)
	os.WriteFile(filepath.Join(dir, "other.txt"), []byte("not a log"), 0o644)

	result, err := Run([]string{dir}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if result.TotalFiles != 1 {
		t.Errorf("expected 1 file, got %d", result.TotalFiles)
	}
	if !result.HasFindings {
		t.Error("expected findings")
	}
}
