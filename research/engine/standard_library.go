
package main

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// -----------------------------------------------------------------------------
// Standard Library Analyzer
// -----------------------------------------------------------------------------

type StandardLibraryAnalyzer struct{}

func (a *StandardLibraryAnalyzer) ID() string {
	return "part_2_standard_library"
}

func (a *StandardLibraryAnalyzer) Name() string {
	return "Go Standard Library Analysis"
}

func (a *StandardLibraryAnalyzer) Order() int {
	return 2
}

func init() {
	registerAnalyzer(&StandardLibraryAnalyzer{})
}

// -----------------------------------------------------------------------------
// Analysis model
// -----------------------------------------------------------------------------

type StandardLibraryIndex struct {
	// GoVersion is the Go version running the analysis engine.
	// It is not necessarily the Go version declared by the Nitro project.
	GoVersion string `json:"scanner_go_version"`
	GOROOT    string `json:"goroot"`

	Packages   []StandardPackageInfo  `json:"packages"`
	Usages     []StandardLibraryUsage `json:"usages"`
	Operations []StandardLibraryUsage `json:"operations"`
	Metrics    map[string]int64       `json:"metrics"`
	Warnings   []string               `json:"warnings"`
}

type StandardPackageInfo struct {
	ImportPath string   `json:"import_path"`
	Files      []string `json:"files"`
	Aliases    []string `json:"aliases,omitempty"`
	UsageCount int64    `json:"usage_count"`
}

type StandardLibraryUsage struct {
	Package   string `json:"package"`
	Alias     string `json:"alias,omitempty"`
	Operation string `json:"operation"`
	Category  string `json:"category"`

	File     string `json:"file"`
	Line     int    `json:"line"`
	Function string `json:"function,omitempty"`

	Expression string `json:"expression,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

type standardFileContext struct {
	file     string
	function string
	imports  map[string]string
	index    *StandardLibraryIndex
}

// -----------------------------------------------------------------------------
// Standard library catalog
// -----------------------------------------------------------------------------

// This catalog describes packages relevant to the investigation.
// It does not assert that Nitro uses every listed package.
var standardLibraryCatalog = map[string]string{
	"bytes":       "Buffer management and byte operations",
	"context":     "Cancellation and execution context propagation",
	"encoding":    "Encoding and serialization",
	"errors":      "Error construction and comparison",
	"fmt":         "Formatting and diagnostics",
	"io":          "Input/output abstractions",
	"math":        "Mathematical operations",
	"reflect":     "Dynamic type and value inspection",
	"runtime":     "Go runtime behavior",
	"sort":        "Sorting operations",
	"strconv":     "Primitive conversion",
	"strings":     "String processing",
	"sync":        "Synchronization primitives",
	"sync/atomic": "Atomic operations and memory ordering",
	"time":        "Time and timer operations",
	"unsafe":      "Low-level memory operations",
}

// -----------------------------------------------------------------------------
// Main analyzer
// -----------------------------------------------------------------------------

func (a *StandardLibraryAnalyzer) Run(
	ctx context.Context,
	analysis *AnalysisContext,
) (PhaseResult, error) {

	result := PhaseResult{
		ID:       a.ID(),
		Name:     a.Name(),
		Status:   "running",
		Findings: []Finding{},
		Metrics:  make(map[string]int64),
		Data:     make(map[string]any),
		Warnings: []string{},
	}

	index := &StandardLibraryIndex{
		GoVersion: runtime.Version(),
		GOROOT:    runtime.GOROOT(),
		Packages:  []StandardPackageInfo{},
		Usages:    []StandardLibraryUsage{},
		Operations: []StandardLibraryUsage{},
		Metrics:   make(map[string]int64),
		Warnings:  []string{},
	}

	files, warnings, err := collectGoFiles(
		ctx,
		analysis.Config.Scope,
		analysis.Config.Exclude,
		analysis.Config.MaxFiles,
	)

	index.Warnings = append(index.Warnings, warnings...)

	if err != nil {
		result.Warnings = append(result.Warnings, index.Warnings...)
		return result, fmt.Errorf("collect Go files: %w", err)
	}

	if len(files) == 0 {
		result.Warnings = append(result.Warnings, index.Warnings...)
		return result, fmt.Errorf("no Go source files found")
	}

	fset := token.NewFileSet()
	packageMap := make(map[string]*StandardPackageInfo)

	for _, filename := range files {
		if err := ctx.Err(); err != nil {
			result.Warnings = append(result.Warnings, index.Warnings...)
			return result, err
		}

		file, parseErr := parser.ParseFile(
			fset,
			filename,
			nil,
			parser.ParseComments|parser.AllErrors,
		)

		if parseErr != nil {
			index.Metrics["parse_errors"]++

			index.Warnings = append(
				index.Warnings,
				fmt.Sprintf("cannot parse %s: %v", filename, parseErr),
			)

			// A partially parsed AST may still be returned by the parser.
			// It is deliberately not analyzed to avoid incomplete evidence.
			continue
		}

		imports := collectStandardImports(
			file,
			fset,
			filename,
			index,
			packageMap,
		)

		inspectStandardFile(
			file,
			fset,
			standardFileContext{
				file:    filename,
				imports: imports,
				index:   index,
			},
		)
	}

	// Build the package list before calculating UsageCount.
	// This avoids updating package records before they are finalized.
	for _, info := range packageMap {
		sort.Strings(info.Files)
		sort.Strings(info.Aliases)

		index.Packages = append(index.Packages, *info)
	}

	sort.Slice(index.Packages, func(i, j int) bool {
		return index.Packages[i].ImportPath <
			index.Packages[j].ImportPath
	})

	// Count recorded usages per imported standard package.
	usageCounts := make(map[string]int64)

	for _, usage := range index.Usages {
		usageCounts[usage.Package]++
	}

	for i := range index.Packages {
		index.Packages[i].UsageCount =
			usageCounts[index.Packages[i].ImportPath]
	}

	sortStandardUsages(index.Usages)
	sortStandardUsages(index.Operations)

	index.Metrics["files_scanned"] = int64(len(files))
	index.Metrics["standard_packages_found"] = int64(len(index.Packages))
	index.Metrics["standard_library_usages"] = int64(len(index.Usages))
	index.Metrics["standard_library_operations"] = int64(len(index.Operations))

	generateStandardLibraryFindings(index, &result)

	result.Metrics = index.Metrics
	result.Data["standard_library_index"] = index

	analysis.PutArtifact("standard_library_index", index)

	result.Warnings = append(result.Warnings, index.Warnings...)
	result.Status = "completed"

	return result, nil
}

// -----------------------------------------------------------------------------
// Standard package identification
// -----------------------------------------------------------------------------

// isStandardLibraryPackage checks whether an import path resolves inside
// GOROOT/src. It does not classify every import without a domain as standard.
func isStandardLibraryPackage(importPath string) bool {
	if importPath == "" || importPath == "C" {
		return false
	}

	root := filepath.Join(runtime.GOROOT(), "src")

	candidate := filepath.Join(
		root,
		filepath.FromSlash(importPath),
	)

	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return false
	}

	absoluteCandidate, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}

	relative, err := filepath.Rel(absoluteRoot, absoluteCandidate)
	if err != nil {
		return false
	}

	if relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return false
	}

	// Resolve symlinks when possible. This prevents a path inside GOROOT/src
	// from being accepted if it resolves outside that directory.
	resolvedRoot, rootErr := filepath.EvalSymlinks(absoluteRoot)
	resolvedCandidate, candidateErr := filepath.EvalSymlinks(absoluteCandidate)

	if rootErr == nil && candidateErr == nil {
		resolvedRelative, relErr := filepath.Rel(
			resolvedRoot,
			resolvedCandidate,
		)

		if relErr != nil ||
			resolvedRelative == ".." ||
			strings.HasPrefix(
				resolvedRelative,
				".."+string(filepath.Separator),
			) {
			return false
		}
	}

	info, err := os.Stat(absoluteCandidate)
	return err == nil && info.IsDir()
}

// -----------------------------------------------------------------------------
// Import collection
// -----------------------------------------------------------------------------

func collectStandardImports(
	file *ast.File,
	fset *token.FileSet,
	filename string,
	index *StandardLibraryIndex,
	packageMap map[string]*StandardPackageInfo,
) map[string]string {

	imports := make(map[string]string)

	for _, imported := range file.Imports {
		importPath, err := strconv.Unquote(imported.Path.Value)
		if err != nil {
			position := fset.Position(imported.Pos())

			index.Warnings = append(
				index.Warnings,
				fmt.Sprintf(
					"invalid import declaration in %s at line %d",
					filename,
					position.Line,
				),
			)

			continue
		}

		if !isStandardLibraryPackage(importPath) {
			continue
		}

		alias := path.Base(importPath)

		if imported.Name != nil {
			alias = imported.Name.Name
		}

		index.Metrics["standard_import_declarations"]++

		if alias == "." {
			index.Metrics["dot_imports"]++

			index.Warnings = append(
				index.Warnings,
				fmt.Sprintf(
					"dot import of %s in %s cannot be reliably associated with selector expressions",
					importPath,
					filename,
				),
			)

			continue
		}

		if alias == "_" {
			index.Metrics["blank_imports"]++
			continue
		}

		imports[alias] = importPath

		info, exists := packageMap[importPath]
		if !exists {
			info = &StandardPackageInfo{
				ImportPath: importPath,
				Files:      []string{},
				Aliases:    []string{},
			}

			packageMap[importPath] = info
		}

		info.Files = appendUniqueStandardString(info.Files, filename)
		info.Aliases = appendUniqueStandardString(info.Aliases, alias)

		if _, known := standardLibraryCatalog[importPath]; known {
			index.Metrics["catalogued_standard_imports"]++
		}

		switch importPath {
		case "sync":
			index.Metrics["sync_imports"]++
		case "sync/atomic":
			index.Metrics["atomic_imports"]++
		case "context":
			index.Metrics["context_imports"]++
		case "runtime":
			index.Metrics["runtime_imports"]++
		case "reflect":
			index.Metrics["reflect_imports"]++
		case "unsafe":
			index.Metrics["unsafe_imports"]++
		case "time":
			index.Metrics["time_imports"]++
		case "bytes":
			index.Metrics["bytes_imports"]++
		case "io":
			index.Metrics["io_imports"]++
		}
	}

	return imports
}

// -----------------------------------------------------------------------------
// AST traversal
// -----------------------------------------------------------------------------

func inspectStandardFile(
	file *ast.File,
	fset *token.FileSet,
	fileContext standardFileContext,
) {

	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		fileContext.function = fn.Name.Name

		if fn.Recv != nil {
			fileContext.function = standardReceiverExpression(fn.Recv) +
				"." + fn.Name.Name
		}

		inspectStandardNode(
			fn.Body,
			fset,
			fileContext,
		)
	}

	// Package-level initializers can also call standard library functions.
	for _, declaration := range file.Decls {
		gen, ok := declaration.(*ast.GenDecl)
		if !ok {
			continue
		}

		for _, specification := range gen.Specs {
			valueSpec, ok := specification.(*ast.ValueSpec)
			if !ok {
				continue
			}

			for _, value := range valueSpec.Values {
				fileContext.function = "<package initializer>"

				inspectStandardNode(
					value,
					fset,
					fileContext,
				)
			}
		}
	}
}

func inspectStandardNode(
	node ast.Node,
	fset *token.FileSet,
	fileContext standardFileContext,
) {

	if node == nil {
		return
	}

	// A selector used as the function expression of a CallExpr must be
	// recorded once, as a call, not again as a standalone selector.
	callSelectors := make(map[token.Pos]struct{})

	ast.Inspect(node, func(current ast.Node) bool {
		call, ok := current.(*ast.CallExpr)
		if !ok {
			return true
		}

		if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
			callSelectors[selector.Pos()] = struct{}{}
		}

		return true
	})

	ast.Inspect(node, func(current ast.Node) bool {
		if current == nil {
			return true
		}

		switch expression := current.(type) {
		case *ast.CallExpr:
			analyzeStandardCall(
				expression,
				fset,
				fileContext,
			)

		case *ast.SelectorExpr:
			if _, isCall := callSelectors[expression.Pos()]; isCall {
				return true
			}

			analyzeStandardSelector(
				expression,
				fset,
				fileContext,
			)

		case *ast.UnaryExpr:
			if expression.Op == token.ARROW {
				position := fset.Position(expression.Pos())

				recordStandardUsage(
					"builtin",
					"channel_receive",
					"language_concurrency",
					"",
					standardExpressionString(expression),
					position,
					fileContext,
					"Channel receive operation detected. This is a Go language primitive, not a standard-library call.",
					fileContext.index,
				)
			}

		case *ast.SendStmt:
			position := fset.Position(expression.Pos())

			recordStandardUsage(
				"builtin",
				"channel_send",
				"language_concurrency",
				"",
				standardExpressionString(expression),
				position,
				fileContext,
				"Channel send operation detected. This is a Go language primitive, not a standard-library call.",
				fileContext.index,
			)
		}

		return true
	})
}

// -----------------------------------------------------------------------------
// Standard library call analysis
// -----------------------------------------------------------------------------

func analyzeStandardCall(
	call *ast.CallExpr,
	fset *token.FileSet,
	fileContext standardFileContext,
) {

	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}

	identifier, ok := selector.X.(*ast.Ident)
	if !ok {
		return
	}

	importPath, imported := fileContext.imports[identifier.Name]
	if !imported {
		return
	}

	operation := selector.Sel.Name

	category, detail := classifyStandardOperation(
		importPath,
		operation,
	)

	if category == "" {
		category = "standard_library"
		detail = "Standard library call detected. Its semantic effect has not been resolved."
	}

	position := fset.Position(call.Pos())

	usage := recordStandardUsage(
		importPath,
		operation,
		category,
		identifier.Name,
		standardExpressionString(call),
		position,
		fileContext,
		detail,
		fileContext.index,
	)

	// Operations contains actual calls only. Usages also includes non-call
	// symbol references and Go language concurrency primitives.
	fileContext.index.Operations = append(
		fileContext.index.Operations,
		usage,
	)
}

// -----------------------------------------------------------------------------
// Selector analysis
// -----------------------------------------------------------------------------

func analyzeStandardSelector(
	selector *ast.SelectorExpr,
	fset *token.FileSet,
	fileContext standardFileContext,
) {

	identifier, ok := selector.X.(*ast.Ident)
	if !ok {
		return
	}

	importPath, imported := fileContext.imports[identifier.Name]
	if !imported {
		return
	}

	operation := selector.Sel.Name
	if operation == "" {
		return
	}

	category, detail := classifyStandardOperation(
		importPath,
		operation,
	)

	if category == "" {
		category = "standard_library_symbol"
		detail = "Standard library symbol reference detected. Its semantic role requires type analysis."
	}

	position := fset.Position(selector.Pos())

	recordStandardUsage(
		importPath,
		operation,
		category,
		identifier.Name,
		standardExpressionString(selector),
		position,
		fileContext,
		detail,
		fileContext.index,
	)
}

// -----------------------------------------------------------------------------
// Operation classification
// -----------------------------------------------------------------------------

func classifyStandardOperation(
	importPath string,
	operation string,
) (string, string) {

	switch importPath {
	case "sync":
		switch operation {
		case "Mutex", "RWMutex":
			return "synchronization", "Mutex type detected. Determine lock ownership, critical sections and protected objects."
		case "WaitGroup":
			return "synchronization", "WaitGroup detected. Determine goroutine lifecycle and completion ordering."
		case "Once":
			return "synchronization", "Once detected. Initialization is restricted to one successful execution."
		case "Cond":
			return "synchronization", "Condition variable detected. Analyze wait and signal ordering."
		case "Map":
			return "concurrent_map", "sync.Map detected. Its concurrency guarantees differ from ordinary maps."
		case "Pool":
			return "object_lifecycle", "sync.Pool detected. Objects may be discarded by the runtime; it is not durable storage."
		case "Lock", "Unlock", "RLock", "RUnlock", "TryLock", "TryRLock":
			return "synchronization", "Lock operation detected. Identify the protected object and all competing accesses."
		case "Add", "Done", "Wait":
			return "synchronization", "WaitGroup operation detected. Analyze synchronization and lifecycle."
		}

	case "sync/atomic":
		return "atomic", "Atomic operation detected. Check the exact operation, memory ordering guarantees and surrounding synchronization."

	case "context":
		switch operation {
		case "Background", "TODO":
			return "context_creation", "Root context creation detected."
		case "WithCancel", "WithCancelCause":
			return "context_cancellation", "Cancellation context created. Determine which operations observe cancellation."
		case "WithDeadline", "WithDeadlineCause", "WithTimeout", "WithTimeoutCause":
			return "context_deadline", "Deadline or timeout context created. Determine whether cancellation is propagated and awaited."
		case "WithoutCancel":
			return "context_lifecycle", "Context cancellation propagation is intentionally removed."
		case "CancelFunc":
			return "context_lifecycle", "Cancellation function type detected."
		case "Done", "Err", "Cause":
			return "context_observation", "Context cancellation or error state is observed."
		}

	case "runtime":
		switch operation {
		case "Gosched":
			return "runtime_scheduling", "Goroutine scheduling yield detected."
		case "Goexit":
			return "runtime_lifecycle", "Current goroutine termination operation detected."
		case "GOMAXPROCS":
			return "runtime_scheduling", "Runtime processor limit operation detected."
		case "GC":
			return "garbage_collection", "Explicit garbage collection request detected."
		case "SetFinalizer":
			return "object_lifecycle", "Finalizer registration detected. Finalizer execution timing is not deterministic."
		case "KeepAlive":
			return "object_lifecycle", "Runtime liveness guarantee detected."
		case "ReadMemStats":
			return "runtime_memory", "Runtime memory statistics operation detected."
		}

	case "reflect":
		switch operation {
		case "ValueOf", "TypeOf":
			return "reflection", "Dynamic value or type inspection detected."
		case "New", "NewAt", "MakeSlice", "MakeMap", "MakeMapWithSize":
			return "reflection_allocation", "Dynamic allocation through reflection detected."
		case "Set", "SetPointer", "SetMapIndex", "SetLen", "SetCap":
			return "reflection_mutation", "Potential mutation through reflection detected. Check CanSet and runtime conditions."
		case "Elem", "Field", "FieldByName", "Index":
			return "reflection_access", "Dynamic value access detected."
		}

	case "unsafe":
		switch operation {
		case "Pointer":
			return "unsafe_memory", "Unsafe pointer conversion detected. Analyze provenance, lifetime and pointer validity."
		case "Sizeof", "Alignof", "Offsetof":
			return "unsafe_layout", "Memory layout inspection detected."
		case "Add", "Slice", "SliceData", "String", "StringData":
			return "unsafe_memory", "Unsafe memory operation detected. Analyze bounds, life
