// Package report merges PowerShell state files into a summary for a client.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/pretera/nemesiis-toolkit/internal/refdata"
)

type StateFile struct {
	Tool           string          `json:"Tool"`
	Version        string          `json:"Version"`
	Cve            string          `json:"Cve"`
	Mode           string          `json:"Mode"`
	GeneratedAtUtc string          `json:"GeneratedAtUtc"`
	Hosts          json.RawMessage `json:"Hosts"`
	Raw            json.RawMessage `json:"Raw"`
}

type HostEntry struct {
	ComputerName   string          `json:"ComputerName"`
	CollectedAtUtc string          `json:"CollectedAtUtc"`
	Os             string          `json:"Os"`
	Verdict        string          `json:"Verdict"`
	ExitCode       int             `json:"ExitCode"`
	IisInstalled   bool            `json:"IisInstalled"`
	IisVersion     string          `json:"IisVersion"`
	W3svcState     string          `json:"W3svcState"`
	AspNetReg      bool            `json:"AspNetRegistered"`
	SystemWeb      json.RawMessage `json:"SystemWeb"`
	Applications   json.RawMessage `json:"Applications"`
	RebootPending  bool            `json:"RebootPending"`
	RestartNeeded  bool            `json:"RestartNeeded"`
	HuntIndicators jsonInt         `json:"HuntIndicators"`
	Findings       json.RawMessage `json:"Findings"`
}

type SystemWebEntry struct {
	Path       string `json:"Path"`
	Version    string `json:"Version"`
	Line       string `json:"Line"`
	FixedBuild string `json:"FixedBuild"`
	Status     string `json:"Status"`
	Note       string `json:"Note"`
}

type AppEntry struct {
	Site               string `json:"Site"`
	AppPath            string `json:"AppPath"`
	TargetFramework    string `json:"TargetFramework"`
	LegacyPathHandling bool   `json:"LegacyPathHandling"`
	Managed            bool   `json:"Managed"`
}

// jsonInt handles JSON numbers that may be int or float.
type jsonInt int

func (j *jsonInt) UnmarshalJSON(data []byte) error {
	var f float64
	if err := json.Unmarshal(data, &f); err != nil {
		*j = 0
		return nil
	}
	*j = jsonInt(int(f))
	return nil
}

type HostSummary struct {
	ComputerName      string `json:"computer_name"`
	BaselineVerdict   string `json:"baseline_verdict,omitempty"`
	BaselineCollected string `json:"baseline_collected,omitempty"`
	VerifyVerdict     string `json:"verify_verdict,omitempty"`
	VerifyCollected   string `json:"verify_collected,omitempty"`
	BaselineDLLs      string `json:"baseline_dlls,omitempty"`
	VerifyDLLs        string `json:"verify_dlls,omitempty"`
	RestartNeeded     bool   `json:"restart_needed"`
	LegacyAppCount    int    `json:"legacy_app_count"`
	ManagedAppCount   int    `json:"managed_app_count"`
	HuntIndicators    int    `json:"hunt_indicators"`
	NeedsAction       bool   `json:"needs_action"`
}

type Report struct {
	Hosts                []*HostSummary `json:"hosts"`
	TotalHosts           int            `json:"total_hosts"`
	Protected            int            `json:"protected"`
	NeedingAction        int            `json:"needing_action"`
	CompromiseIndicators int            `json:"compromise_indicators"`
}

func Generate(paths []string) (*Report, error) {
	files, err := findStateFiles(paths)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no state files found")
	}

	baselines := make(map[string]*HostEntry)
	verifies := make(map[string]*HostEntry)
	allHosts := make(map[string]bool)

	for _, f := range files {
		sf, err := loadStateFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: %s: %v\n", f, err)
			continue
		}
		hosts := parseHosts(sf.Hosts)
		for _, h := range hosts {
			name := h.ComputerName
			allHosts[name] = true
			switch sf.Mode {
			case "Check":
				if prev, ok := baselines[name]; !ok || h.CollectedAtUtc > prev.CollectedAtUtc {
					baselines[name] = h
				}
			case "Verify":
				if prev, ok := verifies[name]; !ok || h.CollectedAtUtc > prev.CollectedAtUtc {
					verifies[name] = h
				}
			}
		}
	}

	var report Report
	var names []string
	for n := range allHosts {
		names = append(names, n)
	}
	sort.Strings(names)

	for _, name := range names {
		base := baselines[name]
		verify := verifies[name]
		hs := &HostSummary{ComputerName: name}

		if base != nil {
			hs.BaselineVerdict = base.Verdict
			hs.BaselineCollected = base.CollectedAtUtc
			hs.BaselineDLLs = summarizeDLLs(base.SystemWeb)
			hs.HuntIndicators = int(base.HuntIndicators)
		}
		if verify != nil {
			hs.VerifyVerdict = verify.Verdict
			hs.VerifyCollected = verify.CollectedAtUtc
			hs.VerifyDLLs = summarizeDLLs(verify.SystemWeb)
			if int(verify.HuntIndicators) > hs.HuntIndicators {
				hs.HuntIndicators = int(verify.HuntIndicators)
			}
		}

		latest := base
		if verify != nil {
			latest = verify
		}
		if latest != nil {
			hs.RestartNeeded = latest.RestartNeeded
			apps := parseApps(latest.Applications)
			for _, a := range apps {
				if a.Managed {
					hs.ManagedAppCount++
					if a.LegacyPathHandling {
						hs.LegacyAppCount++
					}
				}
			}
			hs.NeedsAction = refdata.VerdictNeedsAction(latest.Verdict)
		}

		report.Hosts = append(report.Hosts, hs)
		report.TotalHosts++
		if hs.NeedsAction {
			report.NeedingAction++
		} else {
			report.Protected++
		}
		if hs.HuntIndicators > 0 {
			report.CompromiseIndicators++
		}
	}

	return &report, nil
}

func findStateFiles(paths []string) ([]string, error) {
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
				if !info.IsDir() && strings.HasSuffix(strings.ToLower(path), ".json") {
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

func loadStateFile(path string) (*StateFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sf StateFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return nil, fmt.Errorf("parse error: %w", err)
	}
	if sf.Tool == "" && sf.Cve == "" {
		return nil, fmt.Errorf("not a NemesIIS state file")
	}
	return &sf, nil
}

// parseHosts handles both a JSON array and a single object (PowerShell 5.1 quirk).
func parseHosts(raw json.RawMessage) []*HostEntry {
	if len(raw) == 0 {
		return nil
	}
	var hosts []*HostEntry
	if err := json.Unmarshal(raw, &hosts); err == nil {
		return hosts
	}
	var single HostEntry
	if err := json.Unmarshal(raw, &single); err == nil {
		return []*HostEntry{&single}
	}
	return nil
}

func parseSystemWeb(raw json.RawMessage) []SystemWebEntry {
	if len(raw) == 0 {
		return nil
	}
	var entries []SystemWebEntry
	if err := json.Unmarshal(raw, &entries); err == nil {
		return entries
	}
	var single SystemWebEntry
	if err := json.Unmarshal(raw, &single); err == nil {
		return []SystemWebEntry{single}
	}
	return nil
}

func parseApps(raw json.RawMessage) []AppEntry {
	if len(raw) == 0 {
		return nil
	}
	var entries []AppEntry
	if err := json.Unmarshal(raw, &entries); err == nil {
		return entries
	}
	var single AppEntry
	if err := json.Unmarshal(raw, &single); err == nil {
		return []AppEntry{single}
	}
	return nil
}

func parseFindings(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var entries []string
	if err := json.Unmarshal(raw, &entries); err == nil {
		return entries
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}
	}
	return nil
}

func summarizeDLLs(raw json.RawMessage) string {
	entries := parseSystemWeb(raw)
	if len(entries) == 0 {
		return "none"
	}
	var versions []string
	for _, e := range entries {
		versions = append(versions, e.Version)
	}
	return strings.Join(versions, ", ")
}

func WriteText(w io.Writer, r *Report) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "HOST\tBASELINE\tVERIFY\tDLLs (BEFORE)\tDLLs (AFTER)\tRESTART\tLEGACY APPS\tHUNT\n")
	fmt.Fprintf(tw, "----\t--------\t------\t-------------\t-----------\t-------\t-----------\t----\n")
	for _, h := range r.Hosts {
		restart := ""
		if h.RestartNeeded {
			restart = "YES"
		}
		legacy := ""
		if h.ManagedAppCount > 0 {
			legacy = fmt.Sprintf("%d/%d", h.LegacyAppCount, h.ManagedAppCount)
		}
		hunt := ""
		if h.HuntIndicators > 0 {
			hunt = fmt.Sprintf("%d", h.HuntIndicators)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			h.ComputerName,
			nvl(h.BaselineVerdict, "-"),
			nvl(h.VerifyVerdict, "-"),
			nvl(h.BaselineDLLs, "-"),
			nvl(h.VerifyDLLs, "-"),
			nvl(restart, "-"),
			nvl(legacy, "-"),
			nvl(hunt, "-"),
		)
	}
	tw.Flush()

	fmt.Fprintln(w)
	fmt.Fprintf(w, "Total: %d host(s)  |  Protected: %d  |  Needing action: %d  |  Possible compromise indicators: %d\n",
		r.TotalHosts, r.Protected, r.NeedingAction, r.CompromiseIndicators)
}

func WriteMarkdown(w io.Writer, r *Report) {
	fmt.Fprintln(w, "| Host | Baseline | Verify | DLLs (Before) | DLLs (After) | Restart | Legacy Apps | Hunt |")
	fmt.Fprintln(w, "|------|----------|--------|---------------|-------------|---------|-------------|------|")
	for _, h := range r.Hosts {
		restart := ""
		if h.RestartNeeded {
			restart = "YES"
		}
		legacy := ""
		if h.ManagedAppCount > 0 {
			legacy = fmt.Sprintf("%d/%d", h.LegacyAppCount, h.ManagedAppCount)
		}
		hunt := ""
		if h.HuntIndicators > 0 {
			hunt = fmt.Sprintf("%d", h.HuntIndicators)
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s | %s | %s |\n",
			h.ComputerName,
			nvl(h.BaselineVerdict, "-"),
			nvl(h.VerifyVerdict, "-"),
			nvl(h.BaselineDLLs, "-"),
			nvl(h.VerifyDLLs, "-"),
			nvl(restart, "-"),
			nvl(legacy, "-"),
			nvl(hunt, "-"),
		)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "**Total:** %d host(s) | **Protected:** %d | **Needing action:** %d | **Possible compromise indicators:** %d\n",
		r.TotalHosts, r.Protected, r.NeedingAction, r.CompromiseIndicators)
}

func WriteCSV(w io.Writer, r *Report) error {
	cw := csv.NewWriter(w)
	defer cw.Flush()
	if err := cw.Write([]string{
		"computer_name", "baseline_verdict", "baseline_collected",
		"verify_verdict", "verify_collected",
		"baseline_dlls", "verify_dlls",
		"restart_needed", "legacy_apps", "managed_apps",
		"hunt_indicators", "needs_action",
	}); err != nil {
		return err
	}
	for _, h := range r.Hosts {
		if err := cw.Write([]string{
			h.ComputerName, h.BaselineVerdict, h.BaselineCollected,
			h.VerifyVerdict, h.VerifyCollected,
			h.BaselineDLLs, h.VerifyDLLs,
			fmt.Sprintf("%v", h.RestartNeeded),
			fmt.Sprintf("%d", h.LegacyAppCount),
			fmt.Sprintf("%d", h.ManagedAppCount),
			fmt.Sprintf("%d", h.HuntIndicators),
			fmt.Sprintf("%v", h.NeedsAction),
		}); err != nil {
			return err
		}
	}
	return nil
}

func WriteJSON(w io.Writer, r *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func nvl(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
