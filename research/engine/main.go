
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	EngineName    = "Nitro Six-Part Analysis Engine"
	EngineVersion = "1.0.0"
)

// -----------------------------------------------------------------------------
// Configuration
// -----------------------------------------------------------------------------

// Config contains the complete configuration of the analysis engine.
// Paths are resolved relative to the configuration file's directory.
type Config struct {
	Version int `json:"version"`

	ProjectName string `json:"project_name"`

	// NitroRoot is the local root directory of the Nitro repository.
	NitroRoot string `json:"nitro_root"`

	// Output is the destination of the consolidated JSON report.
	Output string `json:"output"`

	// GoVersion is the expected Go version of the analyzed project.
	// It is informational and will be compared with the detected version.
	GoVersion string `json:"go_version"`

	// Scope defines the directories or packages included in the analysis.
	Scope []string `json:"scope"`

	// Exclude defines directories or patterns excluded from analysis.
	Exclude []string `json:"exclude"`

	// EntryPoints identifies important execution paths to investigate.
	EntryPoints []string `json:"entry_points"`

	// Analysis limits and execution parameters.
	MaxFiles int `json:"max_files"`
	Workers  int `json:"workers"`

	// Analysis capabilities.
	EnableSSA             bool `json:"enable_ssa"`
	EnablePointerAnalysis bool `json:"enable_pointer_analysis"`
	EnableCallGraph       bool `json:"enable_callgraph"`

	// Strict stops the pipeline after the first failed analyzer.
	Strict bool `json:"strict"`

	// SelectedPhases optionally limits execution to specific analyzer IDs.
	SelectedPhases []string `json:"selected_phases"`
}

func defaultConfig() Config {
	return Config{
		Version:     1,
		ProjectName: "Arbitrum Nitro",
		NitroRoot:   ".",
		Output:      "../nitro-six-part-engine.json",
		GoVersion:   "1.25",

		Scope: []string{
			".",
		},

		Exclude: []string{
			".git",
			"node_modules",
			"vendor",
			"build",
			"dist",
			"testdata",
		},

		EntryPoints: []string{
			"TransactionStreamer.ExecuteNextMsg",
			"StateDB.AddBalance",
			"StateDB.SubBalance",
			"StateDB.SetBalance",
			"StateDB.GetBalance",
			"StateDB.Snapshot",
			"StateDB.RevertToSnapshot",
		},

		MaxFiles: 100000,
		Workers:  runtime.NumCPU(),

		EnableSSA:             true,
		EnablePointerAnalysis: true,
		EnableCallGraph:       true,

		Strict: false,
	}
}

// LoadConfig loads and validates the JSON configuration.
func LoadConfig(path string) (Config, string, error) {
	cfg := defaultConfig()

	absoluteConfigPath, err := filepath.Abs(path)
	if err != nil {
		return cfg, "", fmt.Errorf("resolve configuration path: %w", err)
	}

	file, err := os.Open(absoluteConfigPath)
	if err != nil {
		return cfg, "", fmt.Errorf("open configuration: %w", err)
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&cfg); err != nil {
		return cfg, "", fmt.Errorf("decode configuration: %w", err)
	}

	// Reject trailing JSON values.
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return cfg, "", errors.New("configuration contains multiple JSON values")
	}

	configDir := filepath.Dir(absoluteConfigPath)

	if err := cfg.ResolvePaths(configDir); err != nil {
		return cfg, "", err
	}

	if err := cfg.Validate(); err != nil {
		return cfg, "", err
	}

	return cfg, configDir, nil
}

// ResolvePaths converts relative paths into absolute paths.
func (c *Config) ResolvePaths(baseDir string) error {
	resolve := func(path string) (string, error) {
		if path == "" {
			return "", nil
		}

		if filepath.IsAbs(path) {
			return filepath.Clean(path), nil
		}

		return filepath.Abs(filepath.Join(baseDir, path))
	}

	var err error

	c.NitroRoot, err = resolve(c.NitroRoot)
	if err != nil {
		return fmt.Errorf("resolve NitroRoot: %w", err)
	}

	c.Output, err = resolve(c.Output)
	if err != nil {
		return fmt.Errorf("resolve output: %w", err)
	}

	for i, path := range c.Scope {
		c.Scope[i], err = resolve(filepath.Join(c.NitroRoot, path))
		if err != nil {
			return fmt.Errorf("resolve scope path %q: %w", path, err)
		}
	}

	return nil
}

// Validate checks the configuration before starting any analysis.
func (c Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported configuration version: %d", c.Version)
	}

	if c.NitroRoot == "" {
		return errors.New("nitro_root must not be empty")
	}

	info, err := os.Stat(c.NitroRoot)
	if err != nil {
		return fmt.Errorf("Nitro repository is inaccessible: %w", err)
	}

	if !info.IsDir() {
		return errors.New("nitro_root must point to a directory")
	}

	if c.Output == "" {
		return errors.New("output must not be empty")
	}

	if c.MaxFiles <= 0 {
		return errors.New("max_files must be greater than zero")
	}

	if c.Workers <= 0 {
		return errors.New("workers must be greater than zero")
	}

	if len(c.Scope) == 0 {
		return errors.New("scope must contain at least one path")
	}

	for _, path := range c.Scope {
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("scope path %q is inaccessible: %w", path, err)
		}

		if !info.IsDir() {
			return fmt.Errorf("scope path %q is not a directory", path)
		}
	}

	return nil
}

// -----------------------------------------------------------------------------
// Shared analysis structures
// -----------------------------------------------------------------------------

// AnalysisContext is shared by all analysis modules.
// Artifacts allow modules to exchange indexed information without direct
// dependencies on one another.
type AnalysisContext struct {
	Config Config
	Logger *slog.Logger

	StartedAt time.Time

	mu        sync.RWMutex
	Artifacts map[string]any
}

func NewAnalysisContext(cfg Config, logger *slog.Logger) *AnalysisContext {
	return &AnalysisContext{
		Config:    cfg,
		Logger:    logger,
		StartedAt: time.Now().UTC(),
		Artifacts: make(map[string]any),
	}
}

// PutArtifact stores an analysis artifact for other modules.
func (a *AnalysisContext) PutArtifact(key string, value any) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.Artifacts[key] = value
}

// GetArtifact retrieves a previously stored artifact.
func (a *AnalysisContext) GetArtifact(key string) (any, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	value, ok := a.Artifacts[key]
	return value, ok
}

// -----------------------------------------------------------------------------
// Evidence and findings
// -----------------------------------------------------------------------------

// Finding represents an observation made by an analyzer.
// A finding is not automatically a confirmed vulnerability.
type Finding struct {
	ID         string `json:"id"`
	Category   string `json:"category"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`

	Message string `json:"message"`

	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Function string `json:"function,omitempty"`
	Symbol   string `json:"symbol,omitempty"`

	Evidence string `json:"evidence,omitempty"`

	Limitations []string `json:"limitations,omitempty"`
}

// -----------------------------------------------------------------------------
// Analyzer interface
// -----------------------------------------------------------------------------

// Analyzer is implemented by each of the six analysis modules.
type Analyzer interface {
	ID() string
	Name() string
	Order() int

	Run(
		ctx context.Context,
		analysis *AnalysisContext,
	) (PhaseResult, error)
}

// PhaseResult contains the output of one analysis module.
type PhaseResult struct {
	ID   string `json:"id"`
	Name string `json:"name"`

	Status string `json:"status"`

	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	DurationMS int64     `json:"duration_ms"`

	Findings []Finding       `json:"findings"`
	Metrics  map[string]int64 `json:"metrics,omitempty"`

	Data     map[string]any `json:"data,omitempty"`
	Warnings []string       `json:"warnings,omitempty"`

	Error string `json:"error,omitempty"`
}

// -----------------------------------------------------------------------------
// Analyzer registry
// -----------------------------------------------------------------------------

var (
	analyzerRegistry   = make(map[string]Analyzer)
	analyzerRegistryMu sync.RWMutex
)

// registerAnalyzer registers an analyzer during package initialization.
// Duplicate IDs are rejected to avoid silently replacing modules.
func registerAnalyzer(analyzer Analyzer) {
	if analyzer == nil {
		panic("cannot register a nil analyzer")
	}

	id := strings.TrimSpace(analyzer.ID())
	if id == "" {
		panic("analyzer ID must not be empty")
	}

	analyzerRegistryMu.Lock()
	defer analyzerRegistryMu.Unlock()

	if _, exists := analyzerRegistry[id]; exists {
		panic(fmt.Sprintf("duplicate analyzer ID: %s", id))
	}

	analyzerRegistry[id] = analyzer
}

// registeredAnalyzers returns analyzers in deterministic execution order.
func registeredAnalyzers() []Analyzer {
	analyzerRegistryMu.RLock()
	defer analyzerRegistryMu.RUnlock()

	result := make([]Analyzer, 0, len(analyzerRegistry))

	for _, analyzer := range analyzerRegistry {
		result = append(result, analyzer)
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].Order() == result[j].Order() {
			return result[i].ID() < result[j].ID()
		}

		return result[i].Order() < result[j].Order()
	})

	return result
}

// -----------------------------------------------------------------------------
// Engine report
// -----------------------------------------------------------------------------

type ReportMetadata struct {
	Engine        string    `json:"engine"`
	EngineVersion string    `json:"engine_version"`
	Project       string    `json:"project"`
	Scope         string    `json:"scope"`
	GoVersion     string    `json:"go_version"`
	RuntimeGo     string    `json:"runtime_go"`
	NitroRoot     string    `json:"nitro_root"`
	StartedAt     time.Time `json:"started_at"`
	FinishedAt    time.Time `json:"finished_at"`
	DurationMS    int64     `json:"duration_ms"`
}

type EngineReport struct {
	Metadata ReportMetadata `json:"metadata"`

	Status string `json:"status"`

	Phases []PhaseResult `json:"phases"`

	TotalFindings int `json:"total_findings"`

	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// -----------------------------------------------------------------------------
// Engine
// -----------------------------------------------------------------------------

type Engine struct {
	Config Config
	Logger *slog.Logger

	Analyzers []Analyzer
}

// NewEngine initializes the analysis pipeline.
func NewEngine(cfg Config, logger *slog.Logger) (*Engine, error) {
	analyzers := registeredAnalyzers()

	if len(analyzers) == 0 {
		return nil, errors.New("no analyzers registered")
	}

	if err := validateAnalyzerRegistry(analyzers); err != nil {
		return nil, err
	}

	return &Engine{
		Config:    cfg,
		Logger:    logger,
		Analyzers: analyzers,
	}, nil
}

func validateAnalyzerRegistry(analyzers []Analyzer) error {
	seen := make(map[string]bool)

	for _, analyzer := range analyzers {
		if seen[analyzer.ID()] {
			return fmt.Errorf("duplicate analyzer ID: %s", analyzer.ID())
		}

		seen[analyzer.ID()] = true

		if strings.TrimSpace(analyzer.Name()) == "" {
			return fmt.Errorf("analyzer %q has no name", analyzer.ID())
		}
	}

	return nil
}

// Execute runs the selected analysis modules.
func (e *Engine) Execute(ctx context.Context) (EngineReport, error) {
	started := time.Now().UTC()

	analysis := NewAnalysisContext(e.Config, e.Logger)

	report := EngineReport{
		Status: "running",
		Metadata: ReportMetadata{
			Engine:        EngineName,
			EngineVersion: EngineVersion,
			Project:       e.Config.ProjectName,
			Scope:         "Arbitrum One",
			GoVersion:     e.Config.GoVersion,
			RuntimeGo:     runtime.Version(),
			NitroRoot:     e.Config.NitroRoot,
			StartedAt:     started,
		},
		Phases: make([]PhaseResult, 0, len(e.Analyzers)),
		Errors: make([]string, 0),
	}

	selected := make(map[string]bool)

	for _, id := range e.Config.SelectedPhases {
		selected[id] = true
	}

	executed := 0
	failed := false

	for _, analyzer := range e.Analyzers {
		if len(selected) > 0 && !selected[analyzer.ID()] {
			continue
		}

		if err := ctx.Err(); err != nil {
			report.Errors = append(report.Errors, err.Error())
			failed = true
			break
		}

		e.Logger.Info(
			"starting analysis phase",
			"phase", analyzer.ID(),
			"name", analyzer.Name(),
		)

		phaseStarted := time.Now().UTC()

		result, err := analyzer.Run(ctx, analysis)

		phaseFinished := time.Now().UTC()

		result.ID = analyzer.ID()
		result.Name = analyzer.Name()
		result.StartedAt = phaseStarted
		result.FinishedAt = phaseFinished
		result.DurationMS = phaseFinished.Sub(phaseStarted).Milliseconds()

		if result.Findings == nil {
			result.Findings = []Finding{}
		}

		if err != nil {
			result.Status = "failed"
			result.Error = err.Error()

			report.Errors = append(
				report.Errors,
				fmt.Sprintf("%s: %v", analyzer.ID(), err),
			)

			failed = true

			e.Logger.Error(
				"analysis phase failed",
				"phase", analyzer.ID(),
				"error", err,
			)
		} else if result.Status == "" {
			result.Status = "completed"
		}

		report.TotalFindings += len(result.Findings)
		report.Warnings = append(report.Warnings, result.Warnings...)
		report.Phases = append(report.Phases, result)

		executed++

		if err != nil && e.Config.Strict {
			break
		}
	}

	if executed == 0 {
		report.Status = "failed"
		report.Errors = append(
			report.Errors,
			"no analysis phase was executed; check phase selection",
		)
		failed = true
	} else if failed {
		report.Status = "completed_with_errors"
	} else {
		report.Status = "completed"
	}

	finished := time.Now().UTC()

	report.Metadata.FinishedAt = finished
	report.Metadata.DurationMS = finished.Sub(started).Milliseconds()

	if failed {
		return report, errors.New("analysis completed with errors")
	}

	return report, nil
}

// -----------------------------------------------------------------------------
// Report persistence
// -----------------------------------------------------------------------------

// WriteReportAtomic writes the report through a temporary file and renames it.
// This prevents partially written JSON reports from being mistaken for valid
// analysis results.
func WriteReportAtomic(path string, report EngineReport) error {
	if path == "" {
		return errors.New("report output path is empty")
	}

	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("create report directory: %w", err)
	}

	tempFile, err := os.CreateTemp(
		filepath.Dir(path),
		".nitro-analysis-*.tmp",
	)
	if err != nil {
		return fmt.Errorf("create temporary report: %w", err)
	}

	tempPath := tempFile.Name()
	committed := false

	defer func() {
		if !committed {
			_ = os.Remove(tempPath)
		}
	}()

	if err := tempFile.Chmod(0644); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("set report permissions: %w", err)
	}

	encoder := json.NewEncoder(tempFile)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)

	if err := encoder.Encode(report); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("encode report: %w", err)
	}

	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("sync report: %w", err)
	}

	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close report: %w", err)
	}

	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("commit report: %w", err)
	}

	committed = true
	return nil
}

// -----------------------------------------------------------------------------
// Command-line interface
// -----------------------------------------------------------------------------

func main() {
	os.Exit(run())
}

func run() int {
	var (
		configPath string
		outputPath string
		phaseList  string
		showPhases bool
	)

	flag.StringVar(
		&configPath,
		"config",
		"config.json",
		"Path to the engine configuration file",
	)

	flag.StringVar(
		&outputPath,
		"out",
		"",
		"Override the JSON report output path",
	)

	flag.StringVar(
		&phaseList,
		"phase",
		"",
		"Run only selected analyzer IDs (comma-separated)",
	)

	flag.BoolVar(
		&showPhases,
		"list-phases",
		false,
		"List registered analysis phases",
	)

	flag.Parse()

	logger := slog.New(
		slog.NewTextHandler(
			os.Stderr,
			&slog.HandlerOptions{
				Level: slog.LevelInfo,
			},
		),
	)

	if showPhases {
		return listPhases(logger)
	}

	cfg, _, err := LoadConfig(configPath)
	if err != nil {
		logger.Error("configuration error", "error", err)
		return 2
	}

	if outputPath != "" {
		absolute, err := filepath.Abs(outputPath)
		if err != nil {
			logger.Error("invalid output path", "error", err)
			return 2
		}

		cfg.Output = absolute
	}

	if phaseList != "" {
		cfg.SelectedPhases = splitList(phaseList)
	}

	engine, err := NewEngine(cfg, logger)
	if err != nil {
		logger.Error("engine initialization failed", "error", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	logger.Info(
		"starting Nitro analysis engine",
		"version", EngineVersion,
		"nitro_root", cfg.NitroRoot,
		"output", cfg.Output,
	)

	report, executionErr := engine.Execute(ctx)

	writeErr := WriteReportAtomic(cfg.Output, report)
	if writeErr != nil {
		logger.Error("report generation failed", "error", writeErr)
		return 3
	}

	logger.Info(
		"analysis report generated",
		"status", report.Status,
		"phases", len(report.Phases),
		"findings", report.TotalFindings,
		"output", cfg.Output,
	)

	if executionErr != nil {
		logger.Error("analysis finished with errors", "error", executionErr)
		return 1
	}

	return 0
}

func listPhases(logger *slog.Logger) int {
	analyzers := registeredAnalyzers()

	if len(analyzers) == 0 {
		logger.Error("no analyzers registered")
		return 1
	}

	for _, analyzer := range analyzers {
		fmt.Printf(
			"%d  %-24s %s\n",
			analyzer.Order(),
			analyzer.ID(),
			analyzer.Name(),
		)
	}

	return 0
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			result = append(result, part)
		}
	}

	return result
}
