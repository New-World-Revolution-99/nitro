
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// -----------------------------------------------------------------------------
// Dependency Analyzer
// -----------------------------------------------------------------------------

type DependencyAnalyzer struct{}

func (a *DependencyAnalyzer) ID() string {
	return "part_3_dependencies"
}

func (a *DependencyAnalyzer) Name() string {
	return "External Dependency Analysis"
}

func (a *DependencyAnalyzer) Order() int {
	return 3
}

func init() {
	registerAnalyzer(&DependencyAnalyzer{})
}

// -----------------------------------------------------------------------------
// Analysis model
// -----------------------------------------------------------------------------

type DependencyIndex struct {
	ModulePath string `json:"module_path"`
	ModuleRoot string `json:"module_root"`

	GoVersion  string `json:"go_version,omitempty"`
	Toolchain  string `json:"toolchain,omitempty"`
	GoCommand  string `json:"go_command,omitempty"`

	Dependencies []DependencyInfo       `json:"dependencies"`
	Replacements []DependencyReplacement `json:"replacements"`
	Imports      []DependencyImport      `json:"imports"`
	Checksums    []DependencyChecksum    `json:"checksums"`

	Metrics  map[string]int64 `json:"metrics"`
	Warnings []string         `json:"warnings"`
}

type DependencyInfo struct {
	Path    string `json:"path"`
	Version string `json:"version"`

	Indirect bool `json:"indirect"`

	ImportCount int64 `json:"import_count"`

	Replacement *DependencyReplacement `json:"replacement,omitempty"`
}

type DependencyReplacement struct {
	OldPath    string `json:"old_path"`
	OldVersion string `json:"old_version,omitempty"`

	NewPath    string `json:"new_path"`
	NewVersion string `json:"new_version,omitempty"`

	Local    bool   `json:"local"`
	Resolved string `json:"resolved,omitempty"`
	Exists   bool   `json:"exists"`
}

type DependencyImport struct {
	ImportPath string `json:"import_path"`
	Alias      string `json:"alias,omitempty"`

	ModulePath    string `json:"module_path,omitempty"`
	ModuleVersion string `json:"module_version,omitempty"`

	File string `json:"file"`
	Line int    `json:"line"`

	Indirect bool `json:"indirect"`

	Replaced    bool   `json:"replaced"`
	Replacement string `json:"replacement,omitempty"`

	Resolution string `json:"resolution"`
}

type DependencyChecksum struct {
	Module   string `json:"module"`
	Version  string `json:"version"`
	Checksum string `json:"checksum"`
	Kind     string `json:"kind"`
}

type dependencyModuleFile struct {
	Module struct {
		Path string `json:"Path"`
	} `json:"Module"`

	Go       string `json:"Go"`
	Toolchain string `json:"Toolchain"`

	Require []struct {
		Path     string `json:"Path"`
		Version  string `json:"Version"`
		Indirect bool   `json:"Indirect"`
	} `json:"Require"`

	Replace []struct {
		Old struct {
			Path    string `json:"Path"`
			Version string `json:"Version"`
		} `json:"Old"`

		New struct {
			Path    string `json:"Path"`
			Version string `json:"Version"`
		} `json:"New"`
	} `json:"Replace"`
}

type dependencyFileImport struct {
	ImportPath string
	Alias      string
	File       string
	Line       int
}

// -----------------------------------------------------------------------------
// Main analyzer
// -----------------------------------------------------------------------------

func (a *DependencyAnalyzer) Run(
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

	index := &DependencyIndex{
		Dependencies: []DependencyInfo{},
		Replacements: []DependencyReplacement{},
		Imports:      []DependencyImport{},
		Checksums:    []DependencyChecksum{},
		Metrics:     make(map[string]int64),
		Warnings:    []string{},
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

	moduleRoot, err := findDependencyModuleRoot(files)
	if err != nil {
		result.Warnings = append(result.Warnings, index.Warnings...)
		return result, err
	}

	index.ModuleRoot = moduleRoot

	moduleFile := filepath.Join(moduleRoot, "go.mod")

	moduleData, err := readDependencyModule(ctx, moduleRoot)
	if err != nil {
		index.Warnings = append(
			index.Warnings,
			fmt.Sprintf("cannot read module metadata: %v", err),
		)

		result.Warnings = append(result.Warnings, index.Warnings...)
		return result, err
	}

	index.ModulePath = moduleData.Module.Path
	index.GoVersion = moduleData.Go
	index.Toolchain = moduleData.Toolchain

	index.Metrics["declared_dependencies"] = int64(len(moduleData.Require))
	index.Metrics["declared_replacements"] = int64(len(moduleData.Replace))

	dependencyMap := make(map[string]*DependencyInfo)

	for _, required := range moduleData.Require {
		info := &DependencyInfo{
			Path:     required.Path,
			Version:  required.Version,
			Indirect: required.Indirect,
		}

		dependencyMap[required.Path] = info
		index.Dependencies = append(index.Dependencies, *info)
	}

	// Apply replacements to the dependency records.
	replacementMap := make(map[string]DependencyReplacement)

	for _, replacement := range moduleData.Replace {
		record := buildDependencyReplacement(
			moduleRoot,
			replacement.Old.Path,
			replacement.Old.Version,
			replacement.New.Path,
			replacement.New.Version,
		)

		index.Replacements = append(index.Replacements, record)

		key := dependencyReplacementKey(
			replacement.Old.Path,
			replacement.Old.Version,
		)

		replacementMap[key] = record

		if info, exists := dependencyMap[replacement.Old.Path]; exists {
			copyRecord := record
			info.Replacement = &copyRecord
		}
	}

	sort.Slice(index.Dependencies, func(i, j int) bool {
		return index.Dependencies[i].Path < index.Dependencies[j].Path
	})

	sort.Slice(index.Replacements, func(i, j int) bool {
		if index.Replacements[i].OldPath != index.Replacements[j].OldPath {
			return index.Replacements[i].OldPath < index.Replacements[j].OldPath
		}

		return index.Replacements[i].OldVersion <
			index.Replacements[j].OldVersion
	})

	if err := ctx.Err(); err != nil {
		return result, err
	}

	// Parse the imports actually used by the collected Nitro source files.
	fset := token.NewFileSet()
	importCounts := make(map[string]int64)

	for _, filename := range files {
		if err := ctx.Err(); err != nil {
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
				fmt.Sprintf("cannot parse imports in %s: %v", filename, parseErr),
			)

			continue
		}

		imports := collectDependencyFileImports(file, fset, filename)

		for _, imported := range imports {
			if isStandardLibraryPackage(imported.ImportPath) {
				index.Metrics["standard_library_imports"]++
				continue
			}

			record := resolveDependencyImport(
				imported,
				moduleData.Require,
				replacementMap,
			)

			index.Imports = append(index.Imports, record)

			if record.ModulePath != "" {
				importCounts[record.ModulePath]++
			}

			index.Metrics["external_imports"]++

			if record.Resolution == "unresolved" {
				index.Metrics["unresolved_imports"]++
			}

			if record.Replaced {
				index.Metrics["imports_using_replacements"]++
			}
		}
	}

	// Update dependency usage counts after the import scan.
	for i := range index.Dependencies {
		index.Dependencies[i].ImportCount =
			importCounts[index.Dependencies[i].Path]
	}

	sort.Slice(index.Imports, func(i, j int) bool {
		if index.Imports[i].File != index.Imports[j].File {
			return index.Imports[i].File < index.Imports[j].File
		}

		if index.Imports[i].Line != index.Imports[j].Line {
			return index.Imports[i].Line < index.Imports[j].Line
		}

		return index.Imports[i].ImportPath < index.Imports[j].ImportPath
	})

	// Read go.sum without downloading or modifying dependencies.
	sumFile := filepath.Join(moduleRoot, "go.sum")

	checksums, checksumWarnings, checksumErr := readDependencyChecksums(sumFile)

	index.Checksums = checksums
	index.Warnings = append(index.Warnings, checksumWarnings...)

	if checksumErr != nil {
		index.Warnings = append(
			index.Warnings,
			fmt.Sprintf("cannot read go.sum: %v", checksumErr),
		)
	}

	index.Metrics["checksum_entries"] = int64(len(index.Checksums))
	index.Metrics["files_scanned"] = int64(len(files))
	index.Metrics["external_import_records"] = int64(len(index.Imports))
	index.Metrics["local_replacements"] = countLocalDependencyReplacements(index.Replacements)

	generateDependencyFindings(index, &result)

	result.Metrics = index.Metrics
	result.Data["dependency_index"] = index

	analysis.PutArtifact("dependency_index", index)

	result.Warnings = append(result.Warnings, index.Warnings...)
	result.Status = "completed"

	return result, nil
}

// -----------------------------------------------------------------------------
// Module root discovery
// -----------------------------------------------------------------------------

func findDependencyModuleRoot(files []string) (string, error) {
	for _, filename := range files {
		absolute, err := filepath.Abs(filename)
		if err != nil {
			continue
		}

		current := filepath.Dir(absolute)

		for {
			candidate := filepath.Join(current, "go.mod")

			info, statErr := os.Stat(candidate)
			if statErr == nil && !info.IsDir() {
				return current, nil
			}

			parent := filepath.Dir(current)
			if parent == current {
				break
			}

			current = parent
		}
	}

	workingDirectory, err := os.Getwd()
	if err == nil {
		current := workingDirectory

		for {
			candidate := filepath.Join(current, "go.mod")

			info, statErr := os.Stat(candidate)
			if statErr == nil && !info.IsDir() {
				return current, nil
			}

			parent := filepath.Dir(current)
			if parent == current {
				break
			}

			current = parent
		}
	}

	return "", fmt.Errorf(
		"cannot locate go.mod from the collected source files or working directory",
	)
}

// -----------------------------------------------------------------------------
// go.mod metadata
// -----------------------------------------------------------------------------

func readDependencyModule(
	ctx context.Context,
	moduleRoot string,
) (*dependencyModuleFile, error) {

	if _, err := os.Stat(filepath.Join(moduleRoot, "go.mod")); err != nil {
		return nil, fmt.Errorf("go.mod not found in %s: %w", moduleRoot, err)
	}

	goExecutable, err := exec.LookPath("go")
	if err != nil {
		return nil, fmt.Errorf("Go executable not found in PATH: %w", err)
	}

	command := exec.CommandContext(
		ctx,
		goExecutable,
		"mod",
		"edit",
		"-json",
	)

	command.Dir = moduleRoot

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	command.Stdout = &stdout
	command.Stderr = &stderr

	if err := command.Run(); err != nil {
		return nil, fmt.Errorf(
			"go mod edit -json failed: %w; stderr: %s",
			err,
			strings.TrimSpace(stderr.String()),
		)
	}

	var module dependencyModuleFile

	if err := json.Unmarshal(stdout.Bytes(), &module); err != nil {
		return nil, fmt.Errorf("cannot decode go.mod metadata: %w", err)
	}

	if module.Module.Path == "" {
		return nil, fmt.Errorf("go.mod does not declare a module path")
	}

	return &module, nil
}

// -----------------------------------------------------------------------------
// Replacement handling
// -----------------------------------------------------------------------------

func buildDependencyReplacement(
	moduleRoot string,
	oldPath string,
	oldVersion string,
	newPath string,
	newVersion string,
) DependencyReplacement {

	record := DependencyReplacement{
		OldPath:    oldPath,
		OldVersion: oldVersion,
		NewPath:    newPath,
		NewVersion: newVersion,
	}

	if filepath.IsAbs(newPath) || strings.HasPrefix(newPath, ".") {
		record.Local = true

		resolved := newPath
		if !filepath.IsAbs(resolved) {
			resolved = filepath.Join(moduleRoot, resolved)
		}

		absolute, err := filepath.Abs(resolved)
		if err == nil {
			record.Resolved = filepath.Clean(absolute)

			info, statErr := os.Stat(record.Resolved)
			record.Exists = statErr == nil && info.IsDir()
		}

		return record
	}

	// A replacement to another module path is not a local filesystem path.
	record.Local = false
	record.Exists = true

	return record
}

func dependencyReplacementKey(modulePath, version string) string {
	return modulePath + "@" + version
}

// -----------------------------------------------------------------------------
// Import collection
// -----------------------------------------------------------------------------

func collectDependencyFileImports(
	file *ast.File,
	fset *token.FileSet,
	filename string,
) []dependencyFileImport {

	imports := make([]dependencyFileImport, 0, len(file.Imports))

	for _, imported := range file.Imports {
		importPath, err := strconvUnquoteDependency(imported.Path.Value)
		if err != nil {
			continue
		}

		alias := path.Base(importPath)

		if imported.Name != nil {
			alias = imported.Name.Name
		}

		position := fset.Position(imported.Pos())

		imports = append(imports, dependencyFileImport{
			ImportPath: importPath,
			Alias:      alias,
			File:       filename,
			Line:       position.Line,
		})
	}

	return imports
}

func strconvUnquoteDependency(value string) (string, error) {
	return strconv.Unquote(value)
}

// -----------------------------------------------------------------------------
// Import-to-module resolution
// -----------------------------------------------------------------------------

func resolveDependencyImport(
	imported dependencyFileImport,
	requirements []struct {
		Path     string `json:"Path"`
		Version  string `json:"Version"`
		Indirect bool   `json:"Indirect"`
	},
	replacements map[string]DependencyReplacement,
) DependencyImport {

	record := DependencyImport{
		ImportPath: imported.ImportPath,
		Alias:      imported.Alias,
		File:       imported.File,
		Line:       imported.Line,
		Resolution: "unresolved",
	}

	bestMatch := ""

	for _, requirement := range requirements {
		modulePath := requirement.Path

		if imported.ImportPath != modulePath &&
			!strings.HasPrefix(imported.ImportPath, modulePath+"/") {
			continue
		}

		if len(modulePath) > len(bestMatch) {
			bestMatch = modulePath
			record.ModulePath = modulePath
			record.ModuleVersion = requirement.Version
			record.Indirect = requirement.Indirect
		}
	}

	if bestMatch == "" {
		return record
	}

	record.Resolution = "go.mod requirement"

	key := dependencyReplacementKey(
		record.ModulePath,
		record.ModuleVersion,
	)

	replacement, replaced := replacements[key]

	// A replacement without a version applies to all versions of the module.
	if !replaced {
		replacement, replaced = replacements[
			dependencyReplacementKey(record.ModulePath, ""),
		]
	}

	if replaced {
		record.Replaced = true

		if replacement.Local {
			record.Replacement = replacement.Resolved
			record.Resolution = "local replacement"

			if !replacement.Exists {
				record.Resolution = "local replacement missing"
			}
		} else {
			record.Replacement = replacement.NewPath
			record.Resolution = "module replacement"
		}
	}

	return record
}

// -----------------------------------------------------------------------------
// go.sum
// -----------------------------------------------------------------------------

func readDependencyChecksums(
	filename string,
) ([]DependencyChecksum, []string, error) {

	checksums := []DependencyChecksum{}
	warnings := []string{}

	data, err := os.ReadFile(filename)
	if err != nil {
		if os.IsNotExist(err) {
			warnings = append(warnings, "go.sum does not exist")
			return checksums, warnings, nil
		}

		return checksums, warnings, err
	}

	lines := strings.Split(string(data), "\n")

	for lineNumber, line := range lines {
		fields := strings.Fields(line)

		if len(fields) == 0 {
			continue
		}

		if len(fields) != 3 {
			warnings = append(
				warnings,
				fmt.Sprintf("malformed go.sum entry at line %d", lineNumber+1),
			)

			continue
		}

		version := fields[1]
		kind := "module"

		if strings.HasSuffix(version, "/go.mod") {
			version = strings.TrimSuffix(version, "/go.mod")
			kind = "go.mod"
		}

		checksums = append(checksums, DependencyChecksum{
			Module:   fields[0],
			Version:  version,
			Checksum: fields[2],
			Kind:     kind,
		})
	}

	sort.Slice(checksums, func(i, j int) bool {
		if checksums[i].Module != checksums[j].Module {
			return checksums[i].Module < checksums[j].Module
		}

		if checksums[i].Version != checksums[j].Version {
			return checksums[i].Version < checksums[j].Version
		}

		return checksums[i].Kind < checksums[j].Kind
	})

	return checksums, warnings, nil
}

// -----------------------------------------------------------------------------
// Findings
// -----------------------------------------------------------------------------

func generateDependencyFindings(
	index *DependencyIndex,
	result *PhaseResult,
) {

	counter := 0

	for _, replacement := range index.Replacements {
		if !replacement.Local {
			continue
		}

		counter++

		severity := "info"
		message := fmt.Sprintf(
			"Dependency %s is replaced by local path %s.",
			replacement.OldPath,
			replacement.NewPath,
		)

		if !replacement.Exists {
			severity = "warning"
			message = fmt.Sprintf(
				"Local replacement for %s does not resolve to an existing directory: %s.",
				replacement.OldPath,
				replacement.Resolved,
			)
		}

		result.Findings = append(
			result.Findings,
			Finding{
				ID:         fmt.Sprintf("DEP-%03d", counter),
				Category:   "local_dependency_replacement",
				Severity:   severity,
				Confidence: "observed",
				Message:    message,
				File:       filepath.Join(index.ModuleRoot, "go.mod"),
				Symbol:     replacement.OldPath,
				Evidence: fmt.Sprintf(
					"%s => %s",
					replacement.OldPath,
					replacement.NewPath,
				),
				Limitations: "A local replacement identifies the source location used by the module system. Its behavior has not yet been analyzed or proven equivalent to the upstream module.",
			},
		)
	}

	for _, imported := range index.Imports {
		if imported.Resolution == "local replacement missing" {
			counter++

			result.Findings = append(
				result.Findings,
				Finding{
					ID:         fmt.Sprintf("DEP-%03d", counter),
					Category:   "dependency_resolution",
					Severity:   "warning",
					Confidence: "observed",
					Message: fmt.Sprintf(
						"Import %s resolves to a missing local replacement.",
						imported.ImportPath,
					),
					File:     imported.File,
					Line:     imported.Line,
					Symbol:   imported.ImportPath,
					Evidence: imported.Replacement,
					Limitations: "The import-to-module mapping is based on go.mod requirements and replacement declarations. Build tags and package loading have not been evaluated.",
				},
			)
		}
	}

	for _, dependency := range index.Dependencies {
		if dependency.ImportCount == 0 {
			continue
		}

		if dependency.Replacement == nil {
			continue
		}

		if !dependency.Replacement.Local {
			continue
		}

		counter++

		result.Findings = append(
			result.Findings,
			Finding{
				ID:         fmt.Sprintf("DEP-%03d", counter),
				Category:   "local_dependency_source",
				Severity:   "info",
				Confidence: "observed",
				Message: fmt.Sprintf(
					"Imported dependency %s uses a local source replacement.",
					dependency.Path,
				),
				File:     filepath.Join(index.ModuleRoot, "go.mod"),
