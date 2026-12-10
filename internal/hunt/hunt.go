// Package hunt searches IIS W3C extended log files for published NemesIIS exploitation indicators.
package hunt

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/pretera/nemesiis-toolkit/internal/refdata"
)

type Config struct {
	Since      time.Time
	Until      time.Time
	MaxSamples int // per indicator; 0 means unlimited
}

type Match struct {
	IndicatorID string `json:"indicator_id"`
	Description string `json:"description"`
	File        string `json:"file"`
	LineNum     int    `json:"line_num"`
	Raw         string `json:"raw"`
	ClientIP    string `json:"client_ip"`
	Timestamp   string `json:"timestamp"`
	URIStem     string `json:"uri_stem"`
	Method      string `json:"method"`
	UserAgent   string `json:"user_agent"`
	EmptyUA     bool   `json:"empty_ua"`
	StatusCode  string `json:"status_code"`
	Severity    string `json:"severity"` // "high" or "elevated" (empty UA boost)
}

type IndicatorSummary struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Count       int      `json:"count"`
	Samples     []*Match `json:"samples,omitempty"`
}

type IPSummary struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

type DaySummary struct {
	Day   string `json:"day"`
	Count int    `json:"count"`
}

type Result struct {
	TotalFiles  int                 `json:"total_files"`
	TotalLines  int64               `json:"total_lines"`
	ByIndicator []*IndicatorSummary `json:"by_indicator"`
	ByIP        []*IPSummary        `json:"by_ip"`
	ByDay       []*DaySummary       `json:"by_day"`
	Matches     []*Match            `json:"matches"`
	HasFindings bool                `json:"has_findings"`
}

var (
	reWinSxSAspx     = regexp.MustCompile(`(?i)winsxs[^\s]*\.aspx`)
	rePathTraversal  = regexp.MustCompile(`(?:/\.\.\.){3}`)
	reDotRun         = regexp.MustCompile(`\.{3,}`)
	reUnicode201D    = regexp.MustCompile(`(?i)%E2%80%9D|%u201D|\x{201D}`)
	reUnicode2028    = regexp.MustCompile(`(?i)%E2%80%A8|%u2028|\x{2028}`)
	reCookieless     = regexp.MustCompile(`/\((?:X|S)\([^)]*\)\)/`)
	reDropFile       = regexp.MustCompile(`/o_[a-z0-9]{6}\.txt`)
	reNemesiisMarker = regexp.MustCompile(`NEMESIIS-(?:RCE|CMD-BEGIN|CMD-END)`)
)

type winsxsEntry struct {
	ts   time.Time
	uri  string
	file string
	line int
	raw  string
}

func Run(paths []string, cfg Config) (*Result, error) {
	files, err := findLogFiles(paths)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no log files found in the given paths")
	}

	indicatorCounts := make(map[string]int)
	indicatorSamples := make(map[string][]*Match)
	ipCounts := make(map[string]int)
	dayCounts := make(map[string]int)
	var allMatches []*Match
	winsxsByIP := make(map[string][]winsxsEntry)
	var totalLines int64

	for _, f := range files {
		lines, err := processFile(f, cfg, indicatorCounts, indicatorSamples, ipCounts, dayCounts, &allMatches, winsxsByIP)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: %s: %v\n", f, err)
			continue
		}
		totalLines += lines
	}

	correlationMatches := checkCorrelation(winsxsByIP, cfg)
	for _, m := range correlationMatches {
		indicatorCounts["WINSXS_CORRELATION"]++
		if cfg.MaxSamples <= 0 || len(indicatorSamples["WINSXS_CORRELATION"]) < cfg.MaxSamples {
			indicatorSamples["WINSXS_CORRELATION"] = append(indicatorSamples["WINSXS_CORRELATION"], m)
		}
		ipCounts[m.ClientIP]++
		if m.Timestamp != "" {
			if d := dayFromTimestamp(m.Timestamp); d != "" {
				dayCounts[d]++
			}
		}
		allMatches = append(allMatches, m)
	}

	result := &Result{
		TotalFiles:  len(files),
		TotalLines:  totalLines,
		Matches:     allMatches,
		HasFindings: len(allMatches) > 0,
	}

	for _, ind := range refdata.HuntIndicators {
		if c, ok := indicatorCounts[ind.ID]; ok && c > 0 {
			result.ByIndicator = append(result.ByIndicator, &IndicatorSummary{
				ID:          ind.ID,
				Description: ind.Description,
				Count:       c,
				Samples:     indicatorSamples[ind.ID],
			})
		}
	}

	result.ByIP = sortedIPSummaries(ipCounts)
	result.ByDay = sortedDaySummaries(dayCounts)
	return result, nil
}

func processFile(
	path string,
	cfg Config,
	indicatorCounts map[string]int,
	indicatorSamples map[string][]*Match,
	ipCounts map[string]int,
	dayCounts map[string]int,
	allMatches *[]*Match,
	winsxsByIP map[string][]winsxsEntry,
) (int64, error) {
	reader, closer, err := openLog(path)
	if err != nil {
		return 0, err
	}
	defer closer()

	fieldIndex := make(map[string]int)
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)
	var lineNum int
	var totalLines int64

	for scanner.Scan() {
		lineNum++
		totalLines++
		line := scanner.Text()

		if strings.HasPrefix(line, "#") {
			if strings.HasPrefix(line, "#Fields:") {
				fieldIndex = parseFieldsDirective(line)
			}
			continue
		}

		if len(fieldIndex) == 0 {
			continue
		}

		fields := parseLine(line, fieldIndex)
		ts := parseW3CTimestamp(fields["date"], fields["time"])

		if !cfg.Since.IsZero() && !ts.IsZero() && ts.Before(cfg.Since) {
			continue
		}
		if !cfg.Until.IsZero() && !ts.IsZero() && ts.After(cfg.Until) {
			continue
		}

		stem := fields["cs-uri-stem"]
		query := fields["cs-uri-query"]
		method := fields["cs-method"]
		clientIP := fields["c-ip"]
		ua := fields["cs(User-Agent)"]
		status := fields["sc-status"]

		url := stem
		if query != "" && query != "-" {
			url = stem + "?" + query
		}
		emptyUA := ua == "" || ua == "-"

		matched := checkLine(stem, url, method)

		if hasCookielessSession(stem) && len(matched) > 0 {
			matched = append(matched, "COOKIELESS_COMBO")
		}

		if reWinSxSAspx.MatchString(stem) && !ts.IsZero() {
			winsxsByIP[clientIP] = append(winsxsByIP[clientIP], winsxsEntry{
				ts: ts, uri: stem, file: path, line: lineNum, raw: line,
			})
		}

		tsStr := ""
		if !ts.IsZero() {
			tsStr = ts.Format(time.RFC3339)
		}
		day := dayFromTimestamp(tsStr)

		for _, indID := range matched {
			severity := "high"
			if emptyUA {
				severity = "elevated"
			}
			m := &Match{
				IndicatorID: indID,
				Description: refdata.IndicatorDescription(indID),
				File:        path,
				LineNum:     lineNum,
				Raw:         line,
				ClientIP:    clientIP,
				Timestamp:   tsStr,
				URIStem:     stem,
				Method:      method,
				UserAgent:   ua,
				EmptyUA:     emptyUA,
				StatusCode:  status,
				Severity:    severity,
			}
			indicatorCounts[indID]++
			if cfg.MaxSamples <= 0 || len(indicatorSamples[indID]) < cfg.MaxSamples {
				indicatorSamples[indID] = append(indicatorSamples[indID], m)
			}
			ipCounts[clientIP]++
			if day != "" {
				dayCounts[day]++
			}
			*allMatches = append(*allMatches, m)
		}
	}
	return totalLines, scanner.Err()
}

func checkLine(stem, url, method string) []string {
	var matched []string
	if reWinSxSAspx.MatchString(stem) {
		matched = append(matched, "WINSXS_ASPX")
	}
	if rePathTraversal.MatchString(stem) {
		matched = append(matched, "PATH_TRAVERSAL")
	}
	if len(stem) > 250 && reDotRun.MatchString(stem) {
		matched = append(matched, "LONG_URI_DOTS")
	}
	if reUnicode201D.MatchString(url) || reUnicode2028.MatchString(url) {
		matched = append(matched, "UNICODE_SMUGGLE")
	}
	if strings.EqualFold(method, "GET") && reDropFile.MatchString(stem) {
		matched = append(matched, "DROP_FILE_GET")
	}
	if reNemesiisMarker.MatchString(url) {
		matched = append(matched, "NEMESIIS_MARKER")
	}
	return matched
}

func hasCookielessSession(stem string) bool {
	return reCookieless.MatchString(stem)
}

func checkCorrelation(winsxsByIP map[string][]winsxsEntry, cfg Config) []*Match {
	var matches []*Match
	for ip, entries := range winsxsByIP {
		if len(entries) < 2 {
			continue
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].ts.Before(entries[j].ts) })

		found := false
		for i := 0; i < len(entries) && !found; i++ {
			for j := i + 1; j < len(entries); j++ {
				diff := entries[j].ts.Sub(entries[i].ts)
				if diff > 2*time.Second {
					break
				}
				if entries[i].uri != entries[j].uri {
					m := &Match{
						IndicatorID: "WINSXS_CORRELATION",
						Description: refdata.IndicatorDescription("WINSXS_CORRELATION"),
						File:        entries[i].file,
						LineNum:     entries[i].line,
						Raw:         fmt.Sprintf("Correlated: %s requested %s and %s within %.1fs", ip, entries[i].uri, entries[j].uri, diff.Seconds()),
						ClientIP:    ip,
						Timestamp:   entries[i].ts.Format(time.RFC3339),
						URIStem:     entries[i].uri,
						Severity:    "high",
					}
					matches = append(matches, m)
					found = true
					break
				}
			}
		}
	}
	return matches
}

func parseFieldsDirective(line string) map[string]int {
	raw := strings.TrimPrefix(line, "#Fields:")
	raw = strings.TrimSpace(raw)
	parts := strings.Fields(raw)
	idx := make(map[string]int, len(parts))
	for i, name := range parts {
		idx[name] = i
	}
	return idx
}

func parseLine(line string, fieldIndex map[string]int) map[string]string {
	parts := strings.Fields(line)
	fields := make(map[string]string, len(fieldIndex))
	for name, idx := range fieldIndex {
		if idx < len(parts) {
			fields[name] = parts[idx]
		}
	}
	return fields
}

func parseW3CTimestamp(date, timeStr string) time.Time {
	if date == "" || date == "-" || timeStr == "" || timeStr == "-" {
		return time.Time{}
	}
	t, err := time.Parse("2006-01-02 15:04:05", date+" "+timeStr)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func dayFromTimestamp(ts string) string {
	if len(ts) >= 10 {
		return ts[:10]
	}
	return ""
}

func FindLogFiles(paths []string) ([]string, error) {
	return findLogFiles(paths)
}

func findLogFiles(paths []string) ([]string, error) {
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if info.IsDir() {
			err := filepath.Walk(p, func(path string, info os.FileInfo, err error) error {
				if err != nil {
					return nil
				}
				if !info.IsDir() && (strings.HasSuffix(strings.ToLower(path), ".log") || strings.HasSuffix(strings.ToLower(path), ".log.gz")) {
					files = append(files, path)
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		} else {
			files = append(files, p)
		}
	}
	return files, nil
}

func openLog(path string) (io.Reader, func(), error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gr, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		return gr, func() { gr.Close(); f.Close() }, nil
	}
	return f, func() { f.Close() }, nil
}

func sortedIPSummaries(m map[string]int) []*IPSummary {
	var out []*IPSummary
	for ip, c := range m {
		out = append(out, &IPSummary{IP: ip, Count: c})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

func sortedDaySummaries(m map[string]int) []*DaySummary {
	var out []*DaySummary
	for d, c := range m {
		out = append(out, &DaySummary{Day: d, Count: c})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Day < out[j].Day })
	return out
}

func WriteText(w io.Writer, r *Result) {
	fmt.Fprintf(w, "Hunt results: %d file(s), %d line(s) scanned\n", r.TotalFiles, r.TotalLines)
	if !r.HasFindings {
		fmt.Fprintln(w, "No indicators found.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "Note: the HTTP status code is not used to determine whether an exploitation")
		fmt.Fprintln(w, "attempt succeeded. A 404 or 500 does not mean the attack failed.")
		return
	}

	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "=== By Indicator ===")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, s := range r.ByIndicator {
		fmt.Fprintf(tw, "  %s\t%d match(es)\t%s\n", s.ID, s.Count, s.Description)
	}
	tw.Flush()

	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "=== By Client IP ===")
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, s := range r.ByIP {
		fmt.Fprintf(tw, "  %s\t%d match(es)\n", s.IP, s.Count)
	}
	tw.Flush()

	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "=== By Day ===")
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, s := range r.ByDay {
		fmt.Fprintf(tw, "  %s\t%d match(es)\n", s.Day, s.Count)
	}
	tw.Flush()

	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "=== Matching Lines ===")
	for _, m := range r.Matches {
		sev := ""
		if m.EmptyUA {
			sev = " [empty User-Agent]"
		}
		fmt.Fprintf(w, "  [%s] %s:%d%s\n", m.IndicatorID, m.File, m.LineNum, sev)
		fmt.Fprintf(w, "    %s\n", truncate(m.Raw, 200))
	}

	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Note: the HTTP status code is not used to determine whether an exploitation")
	fmt.Fprintln(w, "attempt succeeded. A 404 or 500 does not mean the attack failed.")
}

func WriteJSON(w io.Writer, r *Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func WriteCSV(w io.Writer, r *Result) error {
	cw := csv.NewWriter(w)
	defer cw.Flush()
	if err := cw.Write([]string{"indicator_id", "description", "file", "line_num", "timestamp", "client_ip", "method", "uri_stem", "status_code", "user_agent", "empty_ua", "severity", "raw"}); err != nil {
		return err
	}
	for _, m := range r.Matches {
		emptyUA := "false"
		if m.EmptyUA {
			emptyUA = "true"
		}
		if err := cw.Write([]string{
			m.IndicatorID, m.Description, m.File, fmt.Sprintf("%d", m.LineNum),
			m.Timestamp, m.ClientIP, m.Method, m.URIStem, m.StatusCode,
			m.UserAgent, emptyUA, m.Severity, m.Raw,
		}); err != nil {
			return err
		}
	}
	return nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
