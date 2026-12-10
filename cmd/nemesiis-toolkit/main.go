package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"net/http"

	"github.com/pretera/nemesiis-toolkit/internal/discover"
	"github.com/pretera/nemesiis-toolkit/internal/hunt"
	"github.com/pretera/nemesiis-toolkit/internal/report"
	"github.com/pretera/nemesiis-toolkit/internal/web"
)

var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "discover":
		os.Exit(runDiscover(os.Args[2:]))
	case "check":
		os.Exit(runServe(os.Args[2:]))
	case "hunt":
		os.Exit(runHunt(os.Args[2:]))
	case "report":
		os.Exit(runReport(os.Args[2:]))
	case "version":
		printVersion()
		os.Exit(0)
	case "-h", "--help", "help":
		printUsage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "nemesiis-toolkit — defensive tools for CVE-2026-142748 (NemesIIS)")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Commands:")
	fmt.Fprintln(os.Stderr, "  discover   Find IIS and ASP.NET endpoints on the network")
	fmt.Fprintln(os.Stderr, "  check      Web UI for single-host risk assessment")
	fmt.Fprintln(os.Stderr, "  hunt       Search IIS logs for exploitation indicators")
	fmt.Fprintln(os.Stderr, "  report     Merge PowerShell state files into a summary")
	fmt.Fprintln(os.Stderr, "  version    Print version information")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Run 'nemesiis-toolkit <command> -h' for command-specific help.")
}

func printVersion() {
	fmt.Printf("nemesiis-toolkit %s (commit %s, built %s)\n", version, commit, buildDate)
}

func runDiscover(args []string) int {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	file := fs.String("f", "", "File containing targets (one per line; use - for stdin)")
	ports := fs.String("p", "80,443", "Comma-separated ports to scan")
	concurrency := fs.Int("c", 20, "Number of concurrent requests")
	timeout := fs.Duration("timeout", 5*time.Second, "Per-request timeout")
	rateLimit := fs.Float64("rate", 0, "Max requests per second (0 = no limit)")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	csvOut := fs.Bool("csv", false, "Output as CSV")

	shodanKey := fs.String("shodan", "", "Shodan API key (also read from SHODAN_API_KEY env var)")
	shodanQuery := fs.String("shodan-query", "", "Override the default Shodan search query")
	shodanCountry := fs.String("country", "", "Append country filter to Shodan query (e.g. US)")
	shodanOrg := fs.String("org", "", "Append org filter to Shodan query")
	shodanNet := fs.String("net", "", "Append net filter to Shodan query (e.g. 10.0.0.0/8)")
	active := fs.Bool("active", false, "Also actively probe Shodan results (requires authorisation)")
	check := fs.Bool("check", false, "Run risk assessment probes on IIS/ASP.NET endpoints")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	apiKey := *shodanKey
	if apiKey == "" {
		apiKey = os.Getenv("SHODAN_API_KEY")
	}

	portList := strings.Split(*ports, ",")
	for i := range portList {
		portList[i] = strings.TrimSpace(portList[i])
	}

	// Shodan passive mode
	if apiKey != "" {
		shodanCfg := discover.ShodanConfig{
			APIKey:  apiKey,
			Query:   *shodanQuery,
			Country: *shodanCountry,
			Org:     *shodanOrg,
			Net:     *shodanNet,
		}

		fmt.Fprintln(os.Stderr, "Querying Shodan (passive)...")
		shodanResult, err := discover.ShodanSearch(shodanCfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}

		if *active {
			fmt.Fprintln(os.Stderr, "NOTICE: Ensure you are authorised to scan these targets.")
			var targets []discover.Target
			seen := make(map[string]bool)
			for _, e := range shodanResult.Endpoints {
				key := e.Host + ":" + e.Port
				if !seen[key] {
					seen[key] = true
					targets = append(targets, discover.Target{Host: e.Host, Port: e.Port})
				}
			}
			if len(targets) > 0 {
				fmt.Fprintf(os.Stderr, "Actively probing %d host(s) from Shodan results...\n", len(targets))
				cfg := discover.Config{
					Ports:       portList,
					Concurrency: *concurrency,
					Timeout:     *timeout,
					RateLimit:   *rateLimit,
				}
				activeResult := discover.Run(targets, cfg)
				shodanResult.Endpoints = discover.MergeResults(shodanResult.Endpoints, activeResult.Endpoints)
				shodanResult.HasExposed = false
				for _, e := range shodanResult.Endpoints {
					if e.Classification == "IIS with ASP.NET" || e.Classification == "IIS only" {
						shodanResult.HasExposed = true
						break
					}
				}
			}
		}

		if *check {
			fmt.Fprintln(os.Stderr, "Running risk assessment checks...")
			discover.RunChecks(shodanResult.Endpoints, discover.CheckConfig{
				Timeout:     *timeout,
				Concurrency: *concurrency,
			})
		}

		writeResult(os.Stdout, shodanResult, *jsonOut, *csvOut)
		if shodanResult.HasExposed {
			return 1
		}
		return 0
	}

	// Active scanning mode (no Shodan)
	targets, err := discover.ParseTargets(fs.Args(), *file, portList)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	fmt.Fprintln(os.Stderr, "NOTICE: Ensure you are authorised to scan these targets.")
	fmt.Fprintf(os.Stderr, "Scanning %d target(s) on port(s) %s...\n", len(targets), *ports)

	cfg := discover.Config{
		Ports:       portList,
		Concurrency: *concurrency,
		Timeout:     *timeout,
		RateLimit:   *rateLimit,
	}

	result := discover.Run(targets, cfg)

	if *check {
		fmt.Fprintln(os.Stderr, "Running risk assessment checks...")
		discover.RunChecks(result.Endpoints, discover.CheckConfig{
			Timeout:     *timeout,
			Concurrency: *concurrency,
		})
	}

	writeResult(os.Stdout, result, *jsonOut, *csvOut)
	if result.HasExposed {
		return 1
	}
	return 0
}

func writeResult(w *os.File, result *discover.Result, jsonOut, csvOut bool) {
	switch {
	case jsonOut:
		discover.WriteJSON(w, result)
	case csvOut:
		discover.WriteCSV(w, result)
	default:
		discover.WriteText(w, result)
	}
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8384", "Address to listen on")
	timeout := fs.Duration("timeout", 8*time.Second, "Per-request timeout for checks")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	srv := &web.Server{Timeout: *timeout}
	fmt.Fprintf(os.Stderr, "NemesIIS Check web UI listening on http://%s\n", *listen)
	fmt.Fprintln(os.Stderr, "Press Ctrl+C to stop.")
	if err := http.ListenAndServe(*listen, srv.Handler()); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func runHunt(args []string) int {
	fs := flag.NewFlagSet("hunt", flag.ContinueOnError)
	since := fs.String("since", "", "Only lines on or after this date (YYYY-MM-DD)")
	until := fs.String("until", "", "Only lines on or before this date (YYYY-MM-DD)")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	csvOut := fs.Bool("csv", false, "Output as CSV")
	maxSamples := fs.Int("max-samples", 10, "Max sample lines per indicator (0 = unlimited)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "error: provide log files or directories as arguments")
		fs.Usage()
		return 2
	}

	cfg := hunt.Config{
		MaxSamples: *maxSamples,
	}
	if *since != "" {
		t, err := time.Parse("2006-01-02", *since)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: invalid --since date: %v\n", err)
			return 2
		}
		cfg.Since = t
	}
	if *until != "" {
		t, err := time.Parse("2006-01-02", *until)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: invalid --until date: %v\n", err)
			return 2
		}
		cfg.Until = t.Add(24*time.Hour - time.Nanosecond)
	}

	result, err := hunt.Run(fs.Args(), cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	switch {
	case *jsonOut:
		hunt.WriteJSON(os.Stdout, result)
	case *csvOut:
		hunt.WriteCSV(os.Stdout, result)
	default:
		hunt.WriteText(os.Stdout, result)
	}

	if result.HasFindings {
		return 1
	}
	return 0
}

func runReport(args []string) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	format := fs.String("format", "table", "Output format: table, markdown, csv, json")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "error: provide state files or directories as arguments")
		fs.Usage()
		return 2
	}

	r, err := report.Generate(fs.Args())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	switch *format {
	case "table":
		report.WriteText(os.Stdout, r)
	case "markdown", "md":
		report.WriteMarkdown(os.Stdout, r)
	case "csv":
		report.WriteCSV(os.Stdout, r)
	case "json":
		report.WriteJSON(os.Stdout, r)
	default:
		fmt.Fprintf(os.Stderr, "error: unknown format %q (use table, markdown, csv, or json)\n", *format)
		return 2
	}

	if r.NeedingAction > 0 {
		return 1
	}
	return 0
}
