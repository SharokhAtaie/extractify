package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SharokhAtaie/extractify/scanner"
	blconfig "github.com/betterleaks/betterleaks/v2/config"
	"github.com/logrusorgru/aurora/v4"
	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	fileutil "github.com/projectdiscovery/utils/file"
	urlutil "github.com/projectdiscovery/utils/url"
)

type options struct {
	file           string
	url            string
	list           string
	output         string
	json           bool
	endpoint       bool
	secret         bool
	all            bool
	urls           bool
	header         string
	concurrent     int
	timeout        int
	customPatterns string
	minConfidence  string
	decodeDepth    int
	matchContext   string
	filterExt      goflags.StringSlice
	version        bool
	noColor        bool
	// extract* are resolved after parsing: which flows to run (see resolveExtractModes). Combinations allowed.
	extractEndpoints bool
	extractURLs      bool
	extractSecrets   bool
	dedup            bool
	// exclude* control noise filtering for URL/endpoint findings and file walking.
	exclude           goflags.StringSlice
	excludeFile       string
	noDefaultExcludes bool
	excludeDir        goflags.StringSlice
	scanAllFiles      bool
	// AST hybrid analyzer & agent-ready output options.
	ast          bool
	epContext    string
	ambiguousTSV string
	includeNoise bool
}

// Version of the current build
const VERSION = "1.6.0"

func main() {
	opt := &options{}

	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription("A tool for extracting Endpoints, URLs and Secrets from various sources")

	flagSet.CreateGroup("Inputs", "Inputs",
		flagSet.StringVarP(&opt.url, "url", "u", "", "URL for scanning"),
		flagSet.StringVarP(&opt.list, "list", "l", "", "List of URLs for scanning"),
		flagSet.StringVarP(&opt.file, "file", "f", "", "Local file or directory for scanning"),
	)

	flagSet.CreateGroup("Extract", "Extracts",
		flagSet.BoolVarP(&opt.endpoint, "endpoints", "ee", false, "Extract endpoints"),
		flagSet.BoolVarP(&opt.urls, "urls", "eu", false, "Extract urls"),
		flagSet.BoolVarP(&opt.secret, "secrets", "es", false, "Extract secrets"),
		flagSet.BoolVarP(&opt.all, "all", "ea", false, "Extract all"),
	)

	flagSet.CreateGroup("Others", "Others",
		flagSet.StringVarP(&opt.header, "header", "H", "", "Set custom header"),
		flagSet.IntVarP(&opt.concurrent, "concurrent", "c", 10, "Number of concurrent workers"),
		flagSet.IntVarP(&opt.timeout, "timeout", "t", 20, "Timeout in seconds for HTTP requests"),
		flagSet.StringVarP(&opt.output, "output", "o", "", "Output file to write results"),
		flagSet.BoolVarP(&opt.json, "json", "j", false, "Print JSON to stdout when -o is omitted; with -o, write JSON only (no human-readable console output)"),
		flagSet.StringVarP(&opt.customPatterns, "patterns", "p", "", "Custom secret rules file (.toml betterleaks config or legacy .json patterns)"),
		flagSet.StringVar(&opt.minConfidence, "min-confidence", "", "Minimum secret confidence level (low, medium, high; default medium = drop low/info findings)"),
		flagSet.IntVar(&opt.decodeDepth, "decode-depth", 0, "Recursive decode passes (e.g. base64/hex) when scanning secrets (0 = disabled)"),
		flagSet.StringVar(&opt.matchContext, "match-context", "", "Capture surrounding context around secret matches (betterleaks grammar, e.g. 1L or 1L,40C)"),
		flagSet.BoolVarP(&opt.version, "version", "V", false, "Show version information"),
		flagSet.BoolVarP(&opt.noColor, "no-color", "nc", false, "Disable colorized output"),
		flagSet.BoolVar(&opt.dedup, "dedup", false, "Drop duplicate URLs, endpoints, and secret matches across all sources (first occurrence wins)"),
		flagSet.StringSliceVarP(&opt.filterExt, "filter-extension", "fe", []string{"woff2", "js", "png", "svg", "webp", "mp3", "ttf", "tsx", "json"}, "List of extensions woff2,js,png,svg,webp,mp3,ttf,tsx,json (comma-separated)", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.StringSliceVarP(&opt.exclude, "exclude", "ex", nil, "Exclude URL/endpoint matches (substring, glob, or re:regex, comma-separated)", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.StringVarP(&opt.excludeFile, "exclude-file", "ef", "", "File of exclude patterns for URLs/endpoints (one per line, # comments)"),
		flagSet.BoolVar(&opt.noDefaultExcludes, "no-default-excludes", false, "Disable built-in default URL/endpoint excludes (e.g. w3.org)"),
		flagSet.StringSliceVarP(&opt.excludeDir, "exclude-dir", "ed", nil, "Additional directory names to skip in -f directory mode (comma-separated)", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.BoolVar(&opt.scanAllFiles, "scan-all-files", false, "Disable default directory and binary file skipping in -f mode"),
	)

	flagSet.CreateGroup("AST", "AST & Agent Output",
		flagSet.BoolVar(&opt.ast, "ast", false, "Enable hybrid jsluice AST + regex endpoint analyzer with deterministic 4-bucket triage"),
		flagSet.StringVar(&opt.epContext, "ep-context", scanner.DefaultEndpointContext, "Dual-bounded endpoint context window (NL,MC, e.g. 2L,160C; 0 to disable)"),
		flagSet.StringVar(&opt.ambiguousTSV, "ambiguous-tsv", "", "Write AMBIGUOUS endpoint items across all scanned files to a compact TSV file"),
		flagSet.BoolVar(&opt.includeNoise, "include-noise", false, "Include DROPPED_NOISE items in JSON output"),
	)

	if err := flagSet.Parse(); err != nil {
		gologger.Fatal().Msgf("Could not parse flags: %s\n", err)
	}

	resolveExtractModes(opt)

	// Show version and exit if -V is used
	if opt.version {
		fmt.Printf("Extractify version %s\n", VERSION)
		return
	}

	if opt.url == "" && opt.list == "" && opt.file == "" && !fileutil.HasStdin() {
		printUsage()
		return
	}

	// Guard invalid option values before initializing the scanner.
	if opt.concurrent <= 0 {
		logWarn(opt, "invalid -concurrent %d, falling back to 10", opt.concurrent)
		opt.concurrent = 10
	}
	if opt.decodeDepth < 0 {
		logWarn(opt, "invalid -decode-depth %d, falling back to 0", opt.decodeDepth)
		opt.decodeDepth = 0
	}
	if opt.epContext != "" {
		if _, _, err := scanner.ParseContextWindow(opt.epContext); err != nil {
			logWarn(opt, "invalid -ep-context %q: %v; falling back to %s", opt.epContext, err, scanner.DefaultEndpointContext)
			opt.epContext = scanner.DefaultEndpointContext
		}
	}

	// Build the scanner once: all regexes, extensions, and excludes are
	// compiled here and shared by every worker goroutine.
	sc, err := buildScanner(opt)
	if err != nil {
		logError(opt, "failed to initialize scanner: %v", err)
		os.Exit(1)
	}
	for _, werr := range sc.Warnings {
		logWarn(opt, "%v", werr)
	}

	// Create results channel with sufficient buffer
	resultsChan := make(chan ScanResult, 100)

	// Create wait group for workers
	var wg sync.WaitGroup

	// Start the results collector
	var outputFile *os.File
	if opt.output != "" {
		outputFile, err = os.Create(opt.output)
		if err != nil {
			gologger.Fatal().Msgf("Failed to create output file: %v", err)
		}
		defer outputFile.Close()
	}

	humanConsole := opt.output == "" && !opt.json
	writeJSON := opt.output != "" || opt.json

	collectorDone := make(chan bool)
	go func() {
		collectResults(resultsChan, outputFile, opt, humanConsole, writeJSON)
		collectorDone <- true
	}()

	if opt.file != "" {
		// Process local file or directory
		processInputFile(opt.file, opt, sc, resultsChan)
		close(resultsChan)
		<-collectorDone // Wait for collector to finish

		if opt.output != "" {
			logInfo(opt, "Results saved to %s", opt.output)
		}
		return
	}

	var URLs []string

	// Add single URL if provided
	if opt.url != "" {
		URLs = append(URLs, opt.url)
	}

	// Add URLs from file if provided
	if opt.list != "" {
		if fileutil.FileExists(opt.list) {
			bin, err := os.ReadFile(opt.list)
			if err != nil {
				logError(opt, "Failed to read file %v: %v", opt.list, err)
			} else {
				for _, url := range strings.Fields(string(bin)) {
					if url != "" {
						URLs = append(URLs, url)
					}
				}
			}
		} else {
			gologger.Fatal().Msgf("File %s does not exist", opt.list)
		}
	}

	// Add URLs from stdin if provided
	if fileutil.HasStdin() {
		bin, err := io.ReadAll(os.Stdin)
		if err != nil {
			logError(opt, "Failed to read from stdin: %v", err)
		} else {
			for _, url := range strings.Fields(string(bin)) {
				if url != "" {
					URLs = append(URLs, url)
				}
			}
		}
	}

	// One shared HTTP client: connection reuse across workers instead of a
	// new client (and leaked transport) per request.
	client := newHTTPClient(opt.timeout)
	defer client.CloseIdleConnections()

	// Create a job queue
	jobChan := make(chan string, opt.concurrent)

	// Start workers
	for i := 0; i < opt.concurrent; i++ {
		wg.Add(1)
		go worker(client, jobChan, resultsChan, &wg, opt, sc)
	}

	// Send jobs to workers
	for _, url := range URLs {
		jobChan <- url
	}

	// Close the job channel to signal workers to exit
	close(jobChan)

	// Wait for all workers to finish
	wg.Wait()

	// Close the results channel to signal the collector to exit
	close(resultsChan)

	// Wait for collector to finish
	<-collectorDone

	// Print completion message
	if opt.output != "" {
		logInfo(opt, "Results saved to %s", opt.output)
	}
}

// jsonStdout reports whether JSON goes to stdout (where stray log lines would
// corrupt the output).
func jsonStdout(opt *options) bool {
	return opt.json && opt.output == ""
}

// logInfo prints an info line. In JSON-stdout and no-color modes it goes to
// stderr as plain [INF] so stdout stays clean; otherwise gologger is used.
func logInfo(opt *options, format string, args ...any) {
	if jsonStdout(opt) || opt.noColor {
		fmt.Fprintf(os.Stderr, "[INF] %s\n", fmt.Sprintf(format, args...))
		return
	}
	gologger.Info().Msgf(format, args...)
}

// logWarn prints a warning line (see logInfo for the routing rules).
func logWarn(opt *options, format string, args ...any) {
	if jsonStdout(opt) || opt.noColor {
		fmt.Fprintf(os.Stderr, "[WRN] %s\n", fmt.Sprintf(format, args...))
		return
	}
	gologger.Warning().Msgf(format, args...)
}

// logError prints an error line (see logInfo for the routing rules).
func logError(opt *options, format string, args ...any) {
	if jsonStdout(opt) || opt.noColor {
		fmt.Fprintf(os.Stderr, "[ERR] %s\n", fmt.Sprintf(format, args...))
		return
	}
	gologger.Error().Msgf(format, args...)
}

// scannerHandle wraps the compiled scanner plus any non-fatal compile warnings.
type scannerHandle struct {
	*scanner.Scanner
	Warnings []error
}

// buildScanner loads custom patterns and exclude files once, then compiles
// everything into a single reusable scanner.
func buildScanner(opt *options) (*scannerHandle, error) {
	var excludePatterns []string
	if !opt.noDefaultExcludes {
		excludePatterns = append(excludePatterns, scanner.DefaultEndpointExcludes()...)
	}
	excludePatterns = append(excludePatterns, []string(opt.exclude)...)

	if opt.excludeFile != "" {
		filePatterns, err := scanner.LoadExcludeFile(opt.excludeFile)
		if err != nil {
			return nil, fmt.Errorf("loading exclude file %s: %w", opt.excludeFile, err)
		}
		excludePatterns = append(excludePatterns, filePatterns...)
	}

	var customSecrets []scanner.Secret
	var customTOML *blconfig.Config
	var customTOMLExtends bool
	if opt.extractSecrets && opt.customPatterns != "" {
		if strings.EqualFold(filepath.Ext(opt.customPatterns), ".toml") {
			loaded, extends, err := scanner.LoadCustomRulesTOML(opt.customPatterns)
			if err != nil {
				return nil, fmt.Errorf("loading custom TOML rules %s: %w", opt.customPatterns, err)
			}
			customTOML = loaded
			customTOMLExtends = extends
		} else {
			loaded, err := scanner.LoadCustomSecrets(opt.customPatterns)
			if err != nil {
				logWarn(opt, "Failed to load custom patterns: %v", err)
			} else {
				customSecrets = loaded
			}
		}
	}

	// Normalize the confidence floor: empty (default) means medium so
	// low-confidence heuristic rules (generic keys/passwords) stay silent
	// unless explicitly requested with -min-confidence low.
	minConfidence := strings.ToLower(strings.TrimSpace(opt.minConfidence))
	if minConfidence == "" {
		minConfidence = "medium"
	}
	switch minConfidence {
	case "low", "medium", "high":
	default:
		logWarn(opt, "invalid -min-confidence %q, falling back to medium", opt.minConfidence)
		minConfidence = "medium"
	}

	core, warns, err := scanner.New(scanner.Config{
		FilterExtensions:   []string(opt.filterExt),
		ExcludePatterns:    excludePatterns,
		UseDefaultExcludes: false, // defaults already prepended above
		CustomSecrets:      customSecrets,
		CustomTOML:         customTOML,
		CustomTOMLExtends:  customTOMLExtends,
		MinConfidence:      minConfidence,
		DecodeDepth:        opt.decodeDepth,
		MatchContext:       opt.matchContext,
		WantSecrets:        opt.extractSecrets,
		WantURLs:           opt.extractURLs,
		WantEndpoints:      opt.extractEndpoints,
		WantAST:            opt.ast,
		EndpointContext:    opt.epContext,
	})
	if err != nil {
		return nil, err
	}

	return &scannerHandle{Scanner: core, Warnings: warns}, nil
}

// resolveExtractModes sets opt.extract* from flags: -ea runs all; with no -ee/-eu/-es runs all;
// any combination of -ee/-eu/-es enables those flows together (e.g. -ee -es → endpoints + secrets).
func resolveExtractModes(opt *options) {
	if opt.all {
		opt.extractEndpoints = true
		opt.extractURLs = true
		opt.extractSecrets = true
		return
	}
	if !opt.endpoint && !opt.urls && !opt.secret {
		opt.extractEndpoints = true
		opt.extractURLs = true
		opt.extractSecrets = true
		return
	}
	opt.extractEndpoints = opt.endpoint
	opt.extractURLs = opt.urls
	opt.extractSecrets = opt.secret
}

// ScanResult represents a result from scanning. ordered results (files) carry
// idx so the collector can emit them in walk order regardless of worker timing.
type ScanResult struct {
	Source    string
	Secrets   []scanner.SecretMatched
	URLs      []string
	Endpoints []string
	AST       *scanner.ASTAnalysis
	Error     error
	idx       int
	ordered   bool
}

// Worker function to process URLs concurrently
func worker(client *http.Client, jobs <-chan string, results chan<- ScanResult, wg *sync.WaitGroup, opt *options, sc *scannerHandle) {
	defer wg.Done()

	for url := range jobs {
		result := ScanResult{Source: url}

		data, err := requestWithClient(client, url, opt.header)
		if err != nil {
			result.Error = err
			results <- result
			continue
		}

		out := sc.Scan(url, data)
		result.Secrets = out.Secrets
		result.URLs = out.URLs
		result.Endpoints = out.Endpoints
		result.AST = out.AST

		results <- result
	}
}

// Process a local file or directory
func processInputFile(filePath string, opt *options, sc *scannerHandle, results chan<- ScanResult) {
	fileInfo, err := os.Stat(filePath)
	if err != nil {
		logError(opt, "Failed to read file %v: %v", filePath, err)
		return
	}

	if fileInfo.IsDir() {
		processDirectory(filePath, opt, sc, results)
		return
	}

	if !jsonStdout(opt) {
		logInfo(opt, "Processing file: %s", filePath)
	}

	processFileAt(filePath, 0, opt, sc, results, nil, "")
}

// processFileAt reads, sniff-checks, and scans one file, emitting an ordered
// ScanResult (empty on skip/error so ordering in the collector is preserved).
func processFileAt(path string, idx int, opt *options, sc *scannerHandle, results chan<- ScanResult, cross *scanner.CrossFileIndex, fileKey string) {
	result := ScanResult{Source: path, idx: idx, ordered: true}
	defer func() { results <- result }()

	data, err := os.ReadFile(path)
	if err != nil {
		logError(opt, "Failed to read file %v: %v", path, err)
		return
	}

	// Skip binary content (NUL byte in the first 8 KB) unless scanning all files
	if !opt.scanAllFiles && scanner.IsBinaryContent(data) {
		return
	}

	out := sc.ScanWithCrossFile(path, data, cross, fileKey)
	result.Secrets = out.Secrets
	result.URLs = out.URLs
	result.Endpoints = out.Endpoints
	result.AST = out.AST
}

// Process a directory recursively with opt.concurrent workers. Files are
// enumerated in walk (lexical) order and assigned sequential indexes; the
// collector reorders results so output is deterministic despite parallel scans.
func processDirectory(dirPath string, opt *options, sc *scannerHandle, results chan<- ScanResult) {
	type fileJob struct {
		idx  int
		path string
	}

	var files []fileJob
	skipDirs := make(map[string]struct{}, len(opt.excludeDir))
	for _, dir := range opt.excludeDir {
		skipDirs[dir] = struct{}{}
	}

	err := filepath.WalkDir(dirPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			logError(opt, "Error walking directory %v: %v", dirPath, err)
			return nil
		}

		if d.IsDir() {
			if path != dirPath && !opt.scanAllFiles && scanner.ShouldSkipDir(d.Name(), skipDirs) {
				return filepath.SkipDir
			}
			return nil
		}

		// Skip binary assets by extension unless scanning all files
		if !opt.scanAllFiles && scanner.IsBinaryExt(path) {
			return nil
		}

		files = append(files, fileJob{idx: len(files), path: path})
		return nil
	})

	if err != nil {
		logError(opt, "Error walking directory %v: %v", dirPath, err)
		return
	}

	// Pass 1: for AST directory scans, build the lightweight cross-file
	// wrapper/constant index from all JS/TS files before workers start.
	// Each file is parsed and its syntax tree released before the next file,
	// so memory stays bounded by the small extracted structs.
	var cross *scanner.CrossFileIndex
	if opt.ast {
		jsPaths := make([]string, 0, len(files))
		for _, f := range files {
			if scanner.IsJSSourceFile(f.path) {
				jsPaths = append(jsPaths, f.path)
			}
		}
		if len(jsPaths) > 0 {
			cross = scanner.BuildCrossFileIndex(dirPath, jsPaths, scanner.DefaultASTMaxFileBytes)
		}
	}

	jobs := make(chan fileJob, opt.concurrent)
	var wg sync.WaitGroup
	for i := 0; i < opt.concurrent; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				key := scanner.ModuleKeyForPath(dirPath, job.path)
				processFileAt(job.path, job.idx, opt, sc, results, cross, key)
			}
		}()
	}

	for _, job := range files {
		jobs <- job
	}
	close(jobs)
	wg.Wait()
}

// Collect and process results. Ordered results are buffered and emitted in
// idx order so console streaming, -dedup first-seen ordering, and JSON output
// stay deterministic while scanning runs in parallel.
func collectResults(results <-chan ScanResult, outputFile *os.File, opt *options, humanConsole, writeJSON bool) {
	var aggregated []ScanResult
	needAgg := writeJSON || (humanConsole && opt.dedup) || opt.ambiguousTSV != ""

	nextIdx := 0
	pending := make(map[int]ScanResult)

	emit := func(r ScanResult) {
		if r.Error != nil {
			logError(opt, "Error processing %s: %v", r.Source, r.Error)
			return
		}

		if humanConsole && !opt.dedup {
			handleResults(opt, r, !opt.noColor)
		}

		if needAgg {
			aggregated = append(aggregated, r)
		}
	}

	for result := range results {
		if !result.ordered {
			emit(result)
			continue
		}
		pending[result.idx] = result
		for {
			r, ok := pending[nextIdx]
			if !ok {
				break
			}
			delete(pending, nextIdx)
			nextIdx++
			emit(r)
		}
	}

	// Drain any stragglers (files that errored before sending still arrive,
	// so this is only a safety net) in index order.
	if len(pending) > 0 {
		idxs := make([]int, 0, len(pending))
		for i := range pending {
			idxs = append(idxs, i)
		}
		sort.Ints(idxs)
		for _, i := range idxs {
			emit(pending[i])
		}
	}

	outData := aggregated
	if opt.dedup && len(aggregated) > 0 {
		outData = dedupScanResults(aggregated, opt)
	}

	if humanConsole && opt.dedup {
		for _, r := range outData {
			handleResults(opt, r, !opt.noColor)
		}
	}

	if opt.ambiguousTSV != "" {
		if err := writeAmbiguousTSV(opt.ambiguousTSV, outData); err != nil {
			logError(opt, "failed to write ambiguous TSV %s: %v", opt.ambiguousTSV, err)
		} else {
			logInfo(opt, "Ambiguous TSV saved to %s", opt.ambiguousTSV)
		}
	}

	if !writeJSON {
		return
	}

	var out io.Writer
	switch {
	case opt.output != "":
		out = outputFile
	default:
		out = os.Stdout
	}

	if err := encodeJSONResults(out, outData, opt); err != nil {
		logError(opt, "failed to write json results: %v", err)
	}
}

// dedupScanResults keeps first-seen order across sources: URLs, endpoints, and secret Match strings are unique globally.
// Rows with no remaining hits for enabled extract types are dropped.
func dedupScanResults(in []ScanResult, opt *options) []ScanResult {
	seenURL := make(map[string]struct{})
	seenEP := make(map[string]struct{})
	seenSecret := make(map[string]struct{})
	out := make([]ScanResult, 0, len(in))

	for _, r := range in {
		nr := ScanResult{Source: r.Source, AST: r.AST}
		if opt.extractURLs {
			for _, u := range r.URLs {
				if _, ok := seenURL[u]; ok {
					continue
				}
				seenURL[u] = struct{}{}
				nr.URLs = append(nr.URLs, u)
			}
		}
		if opt.extractEndpoints {
			for _, e := range r.Endpoints {
				if _, ok := seenEP[e]; ok {
					continue
				}
				seenEP[e] = struct{}{}
				nr.Endpoints = append(nr.Endpoints, e)
			}
		}
		if opt.extractSecrets {
			for _, s := range r.Secrets {
				if _, ok := seenSecret[s.Match]; ok {
					continue
				}
				seenSecret[s.Match] = struct{}{}
				nr.Secrets = append(nr.Secrets, s)
			}
		}
		if !scanResultHasAnyFinding(nr, opt) {
			continue
		}
		out = append(out, nr)
	}
	return out
}

func scanResultHasAnyFinding(r ScanResult, opt *options) bool {
	if opt.ast && r.AST != nil {
		if len(r.AST.APIEndpoints) > 0 || len(r.AST.ClientRoutes) > 0 || len(r.AST.Ambiguous) > 0 {
			return true
		}
		if len(r.AST.DetectedWrappers) > 0 || len(r.AST.IndirectWrappers) > 0 {
			return true
		}
		if len(r.AST.RPCHits) > 0 {
			return true
		}
		if opt.includeNoise && len(r.AST.DroppedNoise) > 0 {
			return true
		}
	}
	if opt.extractURLs && len(r.URLs) > 0 {
		return true
	}
	if opt.extractEndpoints && len(r.Endpoints) > 0 {
		return true
	}
	if opt.extractSecrets && len(r.Secrets) > 0 {
		return true
	}
	return false
}

func encodeJSONResults(w io.Writer, aggregated []ScanResult, opt *options) error {
	if opt.ast {
		return encodeASTJSONResults(w, aggregated, opt)
	}
	type jsonRow struct {
		Source    string   `json:"source"`
		URLs      []string `json:"urls,omitempty"`
		Endpoints []string `json:"endpoints,omitempty"`
		Secrets   []string `json:"secrets,omitempty"`
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")

	rows := make([]jsonRow, 0, len(aggregated))
	for _, r := range aggregated {
		var secretMatches []string
		for _, s := range r.Secrets {
			secretMatches = append(secretMatches, s.Match)
		}

		if !scanResultHasAnyFinding(r, opt) {
			continue
		}

		jr := jsonRow{Source: r.Source}
		if opt.extractURLs && len(r.URLs) > 0 {
			jr.URLs = r.URLs
		}
		if opt.extractEndpoints && len(r.Endpoints) > 0 {
			jr.Endpoints = r.Endpoints
		}
		if opt.extractSecrets && len(secretMatches) > 0 {
			jr.Secrets = secretMatches
		}
		rows = append(rows, jr)
	}

	return enc.Encode(rows)
}

// astSummary is the per-bucket count summary emitted with -ast -json.
type astSummary struct {
	APIEndpoints   int `json:"api_endpoints"`
	ClientRoutes   int `json:"client_routes"`
	RPCAndRealtime int `json:"rpc_and_realtime"`
	Ambiguous      int `json:"ambiguous"`
	DroppedNoise   int `json:"dropped_noise"`
	Total          int `json:"total"`
}

// astJSONTarget is one scanned source's deterministic triage buckets.
type astJSONTarget struct {
	Source           string                       `json:"source"`
	APIEndpoints     []scanner.APIEndpoint        `json:"api_endpoints"`
	ClientRoutes     []scanner.ClientRoute        `json:"client_routes"`
	RPCAndRealtime   []scanner.RPCHit             `json:"rpc_and_realtime"`
	Ambiguous        []scanner.AmbiguousItem      `json:"ambiguous"`
	DroppedNoise     []scanner.DroppedNoise       `json:"dropped_noise,omitempty"`
	DetectedWrappers []scanner.WrapperSummary     `json:"detected_wrappers,omitempty"`
	IndirectWrappers []scanner.IndirectWrapperHit `json:"indirect_wrappers,omitempty"`
}

// astJSONDocument is the structured -ast -json output.
type astJSONDocument struct {
	Summary          astSummary                   `json:"summary"`
	DetectedWrappers []scanner.WrapperSummary     `json:"detected_wrappers,omitempty"`
	IndirectWrappers []scanner.IndirectWrapperHit `json:"indirect_wrappers,omitempty"`
	RPCAndRealtime   []scanner.RPCHit             `json:"rpc_and_realtime"`
	Targets          []astJSONTarget              `json:"targets"`
}

func encodeASTJSONResults(w io.Writer, aggregated []ScanResult, opt *options) error {
	doc := astJSONDocument{
		Summary:        astSummary{},
		RPCAndRealtime: []scanner.RPCHit{},
		Targets:        make([]astJSONTarget, 0, len(aggregated)),
	}
	for _, r := range aggregated {
		if r.Error != nil || r.AST == nil {
			continue
		}
		ast := r.AST
		doc.Summary.APIEndpoints += len(ast.APIEndpoints)
		doc.Summary.ClientRoutes += len(ast.ClientRoutes)
		doc.Summary.RPCAndRealtime += len(ast.RPCHits)
		doc.Summary.Ambiguous += len(ast.Ambiguous)
		doc.Summary.DroppedNoise += len(ast.DroppedNoise)
		doc.DetectedWrappers = append(doc.DetectedWrappers, ast.DetectedWrappers...)
		doc.IndirectWrappers = append(doc.IndirectWrappers, ast.IndirectWrappers...)
		doc.RPCAndRealtime = append(doc.RPCAndRealtime, ast.RPCHits...)

		if len(ast.APIEndpoints) == 0 && len(ast.ClientRoutes) == 0 && len(ast.Ambiguous) == 0 &&
			len(ast.DetectedWrappers) == 0 && len(ast.IndirectWrappers) == 0 &&
			len(ast.RPCHits) == 0 &&
			!(opt.includeNoise && len(ast.DroppedNoise) > 0) {
			continue
		}
		target := astJSONTarget{
			Source:           r.Source,
			APIEndpoints:     nonNilAPI(ast.APIEndpoints),
			ClientRoutes:     nonNilRoutes(ast.ClientRoutes),
			RPCAndRealtime:   nonNilRPC(ast.RPCHits),
			Ambiguous:        nonNilAmbiguous(ast.Ambiguous),
			DetectedWrappers: ast.DetectedWrappers,
			IndirectWrappers: ast.IndirectWrappers,
		}
		if opt.includeNoise {
			target.DroppedNoise = nonNilNoise(ast.DroppedNoise)
		}
		doc.Targets = append(doc.Targets, target)
	}
	doc.Summary.Total = doc.Summary.APIEndpoints + doc.Summary.ClientRoutes + doc.Summary.RPCAndRealtime +
		doc.Summary.Ambiguous + doc.Summary.DroppedNoise

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func nonNilAPI(in []scanner.APIEndpoint) []scanner.APIEndpoint {
	if in == nil {
		return []scanner.APIEndpoint{}
	}
	return in
}

func nonNilRoutes(in []scanner.ClientRoute) []scanner.ClientRoute {
	if in == nil {
		return []scanner.ClientRoute{}
	}
	return in
}

func nonNilAmbiguous(in []scanner.AmbiguousItem) []scanner.AmbiguousItem {
	if in == nil {
		return []scanner.AmbiguousItem{}
	}
	return in
}

func nonNilNoise(in []scanner.DroppedNoise) []scanner.DroppedNoise {
	if in == nil {
		return []scanner.DroppedNoise{}
	}
	return in
}

func nonNilRPC(in []scanner.RPCHit) []scanner.RPCHit {
	if in == nil {
		return []scanner.RPCHit{}
	}
	return in
}

// writeAmbiguousTSV writes all AMBIGUOUS items across scanned sources as
// compact TSV for single-shot LLM batch triage:
//
//	id	value	file:line	ast_hint	context
func writeAmbiguousTSV(path string, results []ScanResult) error {
	var b strings.Builder
	id := 0
	for _, r := range results {
		if r.AST == nil {
			continue
		}
		for _, item := range r.AST.Ambiguous {
			ctx := ""
			if len(item.Contexts) > 0 {
				ctx = item.Contexts[0]
			}
			ctx = strings.ReplaceAll(ctx, "\r", "\\r")
			ctx = strings.ReplaceAll(ctx, "\n", "\\n")
			ctx = strings.ReplaceAll(ctx, "\t", "\\t")
			id++
			fmt.Fprintf(&b, "%d\t%s\t%s:%d\t%s\t%s\n", id, item.Value, r.Source, item.Line, item.ASTHint, ctx)
		}
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

func handleResults(opt *options, r ScanResult, colorize bool) {
	if opt.ast {
		handleAST(r.AST, r.Source, colorize, opt.includeNoise)
		return
	}
	if opt.extractSecrets {
		handleSecret(r.Secrets, r.Source, colorize)
	}
	if opt.extractURLs {
		handleURL(r.URLs, r.Source, colorize)
	}
	if opt.extractEndpoints {
		handleEndpoint(r.Endpoints, r.Source, colorize)
	}
}

// handleAST prints the deterministic 4-bucket triage for one source.
func handleAST(ast *scanner.ASTAnalysis, input string, colorize, includeNoise bool) {
	if ast == nil {
		return
	}
	printHeader := func(label string) {
		if colorize {
			fmt.Printf("[%s] %s %s\n", aurora.Blue("INF"), label, input)
		} else {
			fmt.Printf("[INF] %s %s\n", label, input)
		}
	}
	if len(ast.APIEndpoints) > 0 {
		printHeader("API Endpoints")
		for _, ep := range ast.APIEndpoints {
			line := fmt.Sprintf("%s %s", ep.Method, ep.URL)
			if ep.SourceType != "" {
				line += fmt.Sprintf("  [%s, line %d]", ep.SourceType, ep.Line)
			}
			if len(ep.QueryParams) > 0 {
				line += "  query=" + strings.Join(ep.QueryParams, ",")
			}
			if len(ep.BodyParams) > 0 {
				line += "  body=" + strings.Join(ep.BodyParams, ",")
			}
			fmt.Println(line)
		}
		fmt.Println("")
	}
	if len(ast.ClientRoutes) > 0 {
		printHeader("Client Routes")
		for _, rt := range ast.ClientRoutes {
			fmt.Printf("%s  [%s, line %d]\n", rt.URL, rt.Via, rt.Line)
		}
		fmt.Println("")
	}
	if len(ast.RPCHits) > 0 {
		printHeader("RPC & Realtime")
		for _, rpc := range ast.RPCHits {
			line := fmt.Sprintf("%s %s %s", rpc.Kind, rpc.Operation, rpc.NameOrURL)
			if rpc.Method != "" {
				line += "  method=" + rpc.Method
			}
			if len(rpc.Variables) > 0 {
				line += "  vars=" + strings.Join(rpc.Variables, ",")
			}
			if len(rpc.RootFields) > 0 {
				line += "  fields=" + strings.Join(rpc.RootFields, ",")
			}
			if rpc.SHA256Hash != "" {
				line += "  sha256=" + rpc.SHA256Hash
			}
			line += fmt.Sprintf("  [line %d]", rpc.Line)
			fmt.Println(line)
		}
		fmt.Println("")
	}
	if len(ast.Ambiguous) > 0 {
		printHeader("Ambiguous")
		for _, a := range ast.Ambiguous {
			line := fmt.Sprintf("%s  [%s, line %d]", a.Value, a.ASTHint, a.Line)
			if len(a.Contexts) > 0 {
				line += "\n  ctx: " + singleLine(a.Contexts[0])
			}
			fmt.Println(line)
		}
		fmt.Println("")
	}
	if includeNoise && len(ast.DroppedNoise) > 0 {
		printHeader("Dropped Noise")
		for _, n := range ast.DroppedNoise {
			fmt.Printf("%s  [%s, line %d]\n", n.Value, n.Reason, n.Line)
		}
		fmt.Println("")
	}
}

func singleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " \\n ")
	return s
}

func handleSecret(secrets []scanner.SecretMatched, input string, colorize bool) {
	if len(secrets) == 0 {
		return
	}
	if colorize {
		fmt.Printf("[%s] Secrets %s\n", aurora.Blue("INF"), input)
	} else {
		fmt.Printf("[INF] Secrets %s\n", input)
	}

	for _, secret := range secrets {
		var result string
		if colorize {
			result = fmt.Sprintf("%s: %s\n%s: %s\n", aurora.Green("Name"), secret.Secret.Name, aurora.Green("Match"), secret.Match)
		} else {
			result = fmt.Sprintf("Name: %s\nMatch: %s\n", secret.Secret.Name, secret.Match)
		}
		if secret.Context != "" {
			if colorize {
				result += fmt.Sprintf("%s: %s\n", aurora.Cyan("Context"), secret.Context)
			} else {
				result += fmt.Sprintf("Context: %s\n", secret.Context)
			}
		}
		result += "\n"
		fmt.Print(result)
	}
}

func handleEndpoint(endpoints []string, input string, colorize bool) {
	if len(endpoints) == 0 {
		return
	}
	if colorize {
		fmt.Printf("[%s] Endpoints %s\n", aurora.Blue("INF"), input)
	} else {
		fmt.Printf("[INF] Endpoints %s\n", input)
	}

	for _, endpoint := range endpoints {
		fmt.Println(endpoint)
	}
	fmt.Println("")
}

func handleURL(urls []string, input string, colorize bool) {
	if len(urls) == 0 {
		return
	}
	if colorize {
		fmt.Printf("[%s] URLs %s\n", aurora.Blue("INF"), input)
	} else {
		fmt.Printf("[INF] URLs %s\n", input)
	}

	for _, URL := range urls {
		fmt.Println(URL)
	}
	fmt.Println("")
}

func parseURL(url string) (*urlutil.URL, error) {
	urlx, err := urlutil.ParseURL(url, true)
	if err != nil {
		gologger.Debug().Msgf("Failed to parse url %v got %v", url, err)
	}
	return urlx, err
}

// newHTTPClient builds the shared HTTP client: one transport for connection
// reuse across all workers, TLS 1.2+, and a hard 10-redirect cap (returning
// nil from CheckRedirect would allow redirect loops until timeout).
func newHTTPClient(timeout int) *http.Client {
	return &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 100,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true,
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}
}

// normalizeRequestURL validates the target and prepends https:// to
// scheme-less input, preserving path and query.
func normalizeRequestURL(rawURL string) (string, error) {
	u, err := parseURL(rawURL)
	if err != nil || u == nil || u.Host == "" {
		return "", fmt.Errorf("%s: %s", "domain is not valid", rawURL)
	}

	if u.Scheme == "" {
		return "https://" + strings.TrimSpace(rawURL), nil
	}

	return rawURL, nil
}

// requestWithClient performs one GET using the shared client.
func requestWithClient(client *http.Client, URL string, Header string) ([]byte, error) {
	URL, err := normalizeRequestURL(URL)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("GET", URL, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Firefox/120.0")
	req.Header.Set("Accept", "*/*")

	if Header != "" {
		headers := strings.SplitN(Header, ":", 2)
		if len(headers) == 2 {
			req.Header.Set(strings.TrimSpace(headers[0]), strings.TrimSpace(headers[1]))
		} else {
			return nil, fmt.Errorf("custom header is not valid. Example: 'X-header: Value'")
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status code is not 200: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	return body, nil
}

func printUsage() {
	gologger.Print().Msgf("Extractify - A tool for extracting endpoints, URLs, and secrets from various sources\n")

	gologger.Print().Msgf("\nInput Flags:")
	gologger.Print().Msgf("\t-url,      -u       URL for scanning")
	gologger.Print().Msgf("\t-list,     -l       List of URLs for scanning")
	gologger.Print().Msgf("\t-file,     -f       Local file or directory for scanning")
	gologger.Print().Msgf("\tOr list of urls from stdin")

	gologger.Print().Msgf("\nExtract Types:")
	gologger.Print().Msgf("\t-endpoints, -ee      Include endpoints (combine with -eu/-es as needed)")
	gologger.Print().Msgf("\t-urls,      -eu      Include URLs (combine with -ee/-es as needed)")
	gologger.Print().Msgf("\t-secrets,   -es      Include secrets (combine with -ee/-eu as needed)")
	gologger.Print().Msgf("\t-all,       -ea      Extract all types")
	gologger.Print().Msgf("\t(no -ee/-eu/-es)     Extract all types (default)")

	gologger.Print().Msgf("\nOther Options:")
	gologger.Print().Msgf("\t-header,          	-H     Set custom header (e.g., 'Authorization: Bearer token')")
	gologger.Print().Msgf("\t-concurrent,      	-c     Number of concurrent workers [default: 10]")
	gologger.Print().Msgf("\t-timeout,         	-t     Timeout in seconds for HTTP requests [default: 20]")
	gologger.Print().Msgf("\t-output,          	-o     Write JSON results to file")
	gologger.Print().Msgf("\t-json,            	-j     JSON to stdout if no -o; with -o, JSON file only (no human console)")
	gologger.Print().Msgf("\t-dedup                  Deduplicate URLs, endpoints, and secrets across sources (first file wins)")
	gologger.Print().Msgf("\t-patterns,        	-p     Custom secret rules file (.toml betterleaks config or legacy .json patterns)")
	gologger.Print().Msgf("\t-min-confidence          Minimum secret confidence level (low, medium, high) [default: medium]")
	gologger.Print().Msgf("\t-decode-depth            Recursive decode passes for secrets (e.g. base64/hex) [default: 0]")
	gologger.Print().Msgf("\t-match-context           Capture surrounding context around secret matches (e.g. 1L or 1L,40C)")
	gologger.Print().Msgf("\t-ast                     Enable hybrid jsluice AST + regex endpoint analyzer with 4-bucket triage")
	gologger.Print().Msgf("\t-ep-context              Endpoint dual-bounded context window [default: 2L,160C]")
	gologger.Print().Msgf("\t-ambiguous-tsv           Write AMBIGUOUS endpoint items to a compact TSV file")
	gologger.Print().Msgf("\t-include-noise           Include DROPPED_NOISE items in -ast JSON output")
	gologger.Print().Msgf("\t-exclude,         	-ex    Exclude URL/endpoint matches (substring, glob, or re:regex, comma-separated)")
	gologger.Print().Msgf("\t-exclude-file,    	-ef    File of exclude patterns (one per line, # comments)")
	gologger.Print().Msgf("\t-no-default-excludes      Disable built-in default URL/endpoint excludes (e.g. w3.org)")
	gologger.Print().Msgf("\t-exclude-dir,     	-ed    Additional directory names to skip in -f directory mode")
	gologger.Print().Msgf("\t-scan-all-files          Disable default directory and binary file skipping in -f mode")
	gologger.Print().Msgf("\t-version,         	-V     Show version information")
	gologger.Print().Msgf("\t-no-color,        	-nc    Disable colorized output")
	gologger.Print().Msgf("\t-filter-extension, -fe   Filter extensions in endpoint results [default: woff2,js,png,svg,webp,mp3,ttf,tsx,json]")

	gologger.Print().Msgf("\nExamples:")
	gologger.Print().Msgf("\textractify -u https://example.com")
	gologger.Print().Msgf("\textractify -l urls.txt -es -o results.json")
	gologger.Print().Msgf("\textractify -f javascript_files/ -ea")
	gologger.Print().Msgf("\textractify -f ./js/ -fe woff2,js,png -ex \"goog.,countries.json\" -dedup")
	gologger.Print().Msgf("\textractify -f ./js/ -ef excludes.txt -dedup -j")
	gologger.Print().Msgf("\tcat urls.txt | extractify -ea -c 20")
}
