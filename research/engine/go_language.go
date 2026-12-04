
package main

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// -----------------------------------------------------------------------------
// Go Language Analyzer
// -----------------------------------------------------------------------------

type GoLanguageAnalyzer struct{}

func (a *GoLanguageAnalyzer) ID() string {
	return "part_1_go_language"
}

func (a *GoLanguageAnalyzer) Name() string {
	return "Go Language Semantics Analysis"
}

func (a *GoLanguageAnalyzer) Order() int {
	return 1
}

func init() {
	registerAnalyzer(&GoLanguageAnalyzer{})
}

// -----------------------------------------------------------------------------
// Internal analysis structures
// -----------------------------------------------------------------------------

type GoLanguageIndex struct {
	Files      []GoSourceFile       `json:"files"`
	Functions  []GoFunctionInfo     `json:"functions"`
	Types      []GoTypeInfo         `json:"types"`
	Imports    []GoImportInfo       `json:"imports"`
	References []GoLanguageReference `json:"references"`
	Metrics    map[string]int64     `json:"metrics"`
}

type GoSourceFile struct {
	Path         string `json:"path"`
	Package      string `json:"package"`
	Lines        int    `json:"lines"`
	Declarations int    `json:"declarations"`
}

type GoFunctionInfo struct {
	Name             string `json:"name"`
	Receiver         string `json:"receiver,omitempty"`
	ReceiverIsPointer bool   `json:"receiver_is_pointer"`
	File             string `json:"file"`
	Line             int    `json:"line"`
	PointerReturns   int    `json:"pointer_returns"`
	Parameters       int    `json:"parameters"`
	IsGeneric        bool   `json:"is_generic"`
	IsMethod         bool   `json:"is_method"`
}

type GoTypeInfo struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	IsGeneric  bool   `json:"is_generic"`
	IsExported bool   `json:"is_exported"`
}

type GoImportInfo struct {
	Path  string `json:"path"`
	Alias string `json:"alias,omitempty"`
	File  string `json:"file"`
	Line  int    `json:"line"`
}

type GoLanguageReference struct {
	Category string `json:"category"`
	Operation string `json:"operation"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Function  string `json:"function,omitempty"`
	Symbol    string `json:"symbol,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

type goFileContext struct {
	file     string
	fset     *token.FileSet
	function string
}

// -----------------------------------------------------------------------------
// Main analyzer
// -----------------------------------------------------------------------------

func (a *GoLanguageAnalyzer) Run(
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

	index := &GoLanguageIndex{
		Files:      []GoSourceFile{},
		Functions:  []GoFunctionInfo{},
		Types:      []GoTypeInfo{},
		Imports:    []GoImportInfo{},
		References: []GoLanguageReference{},
		Metrics:    make(map[string]int64),
	}

	fset := token.NewFileSet()

	files, warnings, err := collectGoFiles(
		ctx,
		analysis.Config.Scope,
		analysis.Config.Exclude,
		analysis.Config.MaxFiles,
	)

	result.Warnings = append(result.Warnings, warnings...)

	if err != nil {
		return result, fmt.Errorf("collect Go files: %w", err)
	}

	if len(files) == 0 {
		return result, fmt.Errorf("no Go source files found in configured scope")
	}

	for _, path := range files {
		if err := ctx.Err(); err != nil {
			return result, err
		}

		file, err := parser.ParseFile(
			fset,
			path,
			nil,
			parser.ParseComments|parser.AllErrors,
		)

		if err != nil {
			result.Warnings = append(
				result.Warnings,
				fmt.Sprintf("AST parsing error in %s: %v", path, err),
			)
			index.Metrics["parse_errors"]++
			continue
		}

		analyzeGoFile(file, fset, path, index)
	}

	if len(index.Files) == 0 {
		return result, fmt.Errorf("no Go files could be parsed successfully")
	}

	generateGoLanguageFindings(index, &result)

	index.Metrics["files_analyzed"] = int64(len(index.Files))
	index.Metrics["functions_indexed"] = int64(len(index.Functions))
	index.Metrics["types_indexed"] = int64(len(index.Types))
	index.Metrics["imports_indexed"] = int64(len(index.Imports))
	index.Metrics["references_indexed"] = int64(len(index.References))

	result.Metrics = index.Metrics
	result.Data["go_language_index"] = index

	analysis.PutArtifact("go_language_index", index)

	result.Status = "completed"

	return result, nil
}

// -----------------------------------------------------------------------------
// File discovery
// -----------------------------------------------------------------------------

func collectGoFiles(
	ctx context.Context,
	roots []string,
	exclusions []string,
	maxFiles int,
) ([]string, []string, error) {

	var (
		files    []string
		warnings []string
	)

	excluded := make(map[string]bool)

	for _, item := range exclusions {
		excluded[filepath.Clean(item)] = true
	}

	for _, root := range roots {
		err := filepath.WalkDir(
			root,
			func(path string, entry os.DirEntry, walkErr error) error {

				if err := ctx.Err(); err != nil {
					return err
				}

				if walkErr != nil {
					warnings = append(
						warnings,
						fmt.Sprintf("cannot inspect %s: %v", path, walkErr),
					)
					return nil
				}

				if entry.IsDir() {
					if path != root {
						name := entry.Name()

						if excluded[name] || strings.HasPrefix(name, ".") {
							return filepath.SkipDir
						}
					}

					return nil
				}

				if !strings.HasSuffix(entry.Name(), ".go") {
					return nil
				}

				files = append(files, path)

				if maxFiles > 0 && len(files) > maxFiles {
					return fmt.Errorf(
						"maximum file limit exceeded: %d",
						maxFiles,
					)
				}

				return nil
			},
		)

		if err != nil {
			return files, warnings, err
		}
	}

	sort.Strings(files)

	return files, warnings, nil
}

// -----------------------------------------------------------------------------
// AST analysis
// -----------------------------------------------------------------------------

func analyzeGoFile(
	file *ast.File,
	fset *token.FileSet,
	path string,
	index *GoLanguageIndex,
) {

	position := fset.Position(file.Pos())

	index.Files = append(index.Files, GoSourceFile{
		Path:         path,
		Package:      file.Name.Name,
		Lines:        countSourceLines(path),
		Declarations: len(file.Decls),
	})

	index.Metrics["packages"]++

	for _, imported := range file.Imports {
		importPath, err := strconv.Unquote(imported.Path.Value)
		if err != nil {
			continue
		}

		alias := ""

		if imported.Name != nil {
			alias = imported.Name.Name
		}

		pos := fset.Position(imported.Pos())

		index.Imports = append(index.Imports, GoImportInfo{
			Path:  importPath,
			Alias: alias,
			File:  path,
			Line:  pos.Line,
		})

		analyzeImport(importPath, alias, path, pos.Line, index)
	}

	for _, declaration := range file.Decls {

		switch decl := declaration.(type) {

		case *ast.FuncDecl:
			analyzeFunction(decl, fset, path, index)

		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				switch item := spec.(type) {

				case *ast.TypeSpec:
					analyzeType(item, fset, path, index)

				case *ast.ValueSpec:
					analyzeValueSpec(item, fset, path, index)
				}
			}
		}
	}

	_ = position
}

// -----------------------------------------------------------------------------
// Function analysis
// -----------------------------------------------------------------------------

func analyzeFunction(
	fn *ast.FuncDecl,
	fset *token.FileSet,
	path string,
	index *GoLanguageIndex,
) {

	position := fset.Position(fn.Pos())

	info := GoFunctionInfo{
		Name:     fn.Name.Name,
		File:     path,
		Line:     position.Line,
		IsMethod: fn.Recv != nil,
	}

	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		receiver := fn.Recv.List[0].Type

		info.Receiver = expressionString(receiver)

		_, info.ReceiverIsPointer = receiver.(*ast.StarExpr)
	}

	if fn.Type.TypeParams != nil {
		info.IsGeneric = true
		index.Metrics["generic_functions"]++
	}

	if fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			info.Parameters += len(field.Names)

			if len(field.Names) == 0 {
				info.Parameters++
			}
		}
	}

	if fn.Type.Results != nil {
		for _, field := range fn.Type.Results.List {
			if _, ok := field.Type.(*ast.StarExpr); ok {
				info.PointerReturns++
			}
		}
	}

	index.Functions = append(index.Functions, info)

	index.Metrics["functions"]++

	if info.IsMethod {
		index.Metrics["methods"]++
	}

	if info.ReceiverIsPointer {
		index.Metrics["pointer_receivers"]++
	}

	if info.PointerReturns > 0 {
		index.Metrics["pointer_return_functions"]++
	}

	if fn.Body == nil {
		return
	}

	inspectGoFunction(
		fn.Body,
		goFileContext{
			file:     path,
			fset:     fset,
			function: fn.Name.Name,
		},
		index,
	)
}

// -----------------------------------------------------------------------------
// Type analysis
// -----------------------------------------------------------------------------

func analyzeType(
	spec *ast.TypeSpec,
	fset *token.FileSet,
	path string,
	index *GoLanguageIndex,
) {

	kind := "other"

	switch spec.Type.(type) {
	case *ast.StructType:
		kind = "struct"
		index.Metrics["struct_types"]++

	case *ast.InterfaceType:
		kind = "interface"
		index.Metrics["interface_types"]++

	case *ast.ArrayType:
		kind = "array_or_slice"

	case *ast.MapType:
		kind = "map"

	case *ast.ChanType:
		kind = "channel"

	case *ast.FuncType:
		kind = "function_type"
	}

	isGeneric := spec.TypeParams != nil

	if isGeneric {
		index.Metrics["generic_types"]++
	}

	position := fset.Position(spec.Pos())

	index.Types = append(index.Types, GoTypeInfo{
		Name:       spec.Name.Name,
		Kind:       kind,
		File:       path,
		Line:       position.Line,
		IsGeneric:  isGeneric,
		IsExported: ast.IsExported(spec.Name.Name),
	})

	if structure, ok := spec.Type.(*ast.StructType); ok {
		analyzeStructFields(structure, spec.Name.Name, fset, path, index)
	}
}

func analyzeStructFields(
	structure *ast.StructType,
	typeName string,
	fset *token.FileSet,
	path string,
	index *GoLanguageIndex,
) {

	for _, field := range structure.Fields.List {
		if field == nil {
			continue
		}

		switch field.Type.(type) {
		case *ast.StarExpr:
			index.Metrics["pointer_fields"]++

			recordReference(
				"pointer",
				"struct_pointer_field",
				path,
				fset.Position(field.Pos()).Line,
				"",
				typeName,
				expressionString(field.Type),
				index,
			)

		case *ast.ArrayType:
			index.Metrics["slice_or_array_fields"]++

		case *ast.MapType:
			index.Metrics["map_fields"]++
		}
	}
}

// -----------------------------------------------------------------------------
// Global variable and constant analysis
// -----------------------------------------------------------------------------

func analyzeValueSpec(
	spec *ast.ValueSpec,
	fset *token.FileSet,
	path string,
	index *GoLanguageIndex,
) {

	for _, value := range spec.Values {
		ast.Inspect(value, func(node ast.Node) bool {
			switch node.(type) {
			case *ast.FuncLit:
				index.Metrics["global_function_literals"]++
			}

			return true
		})
	}

	if spec.Type != nil {
		switch spec.Type.(type) {
		case *ast.StarExpr:
			index.Metrics["global_pointer_declarations"]++
		case *ast.MapType:
			index.Metrics["global_map_declarations"]++
		case *ast.ArrayType:
			index.Metrics["global_slice_or_array_declarations"]++
		}
	}

	for _, name := range spec.Names {
		if name == nil {
			continue
		}

		_ = fset.Position(name.Pos())
	}

	_ = path
}

// -----------------------------------------------------------------------------
// Function body inspection
// -----------------------------------------------------------------------------

func inspectGoFunction(
	body *ast.BlockStmt,
	fileContext goFileContext,
	index *GoLanguageIndex,
) {

	ast.Inspect(body, func(node ast.Node) bool {

		if node == nil {
			return true
		}

		position := fileContext.fset.Position(node.Pos())

		switch current := node.(type) {

		case *ast.UnaryExpr:
			if current.Op == token.AND {
				index.Metrics["address_operations"]++

				recordReference(
					"pointer",
					"address_of",
					fileContext.file,
					position.Line,
					fileContext.function,
					"",
					expressionString(current.X),
					index,
				)
			}

			if current.Op == token.MUL {
				index.Metrics["pointer_dereferences"]++

				recordReference(
					"pointer",
					"dereference",
					fileContext.file,
					position.Line,
					fileContext.function,
					"",
					expressionString(current.X),
					index,
				)
			}

		case *ast.AssignStmt:
			analyzeAssignment(current, fileContext, index)

		case *ast.IncDecStmt:
			index.Metrics["increment_decrement_operations"]++

		case *ast.GoStmt:
			index.Metrics["goroutine_launches"]++

			recordReference(
				"concurrency",
				"goroutine_launch",
				fileContext.file,
				position.Line,
				fileContext.function,
				"",
				expressionString(current.Call),
				index,
			)

		case *ast.DeferStmt:
			index.Metrics["defer_operations"]++

			recordReference(
				"execution",
				"defer",
				fileContext.file,
				position.Line,
				fileContext.function,
				"",
				expressionString(current.Call),
				index,
			)

		case *ast.FuncLit:
			index.Metrics["closures"]++

			recordReference(
				"closure",
				"function_literal",
				fileContext.file,
				position.Line,
				fileContext.function,
				"",
				"Closure detected; captured variables require separate data-flow analysis.",
				index,
			)

		case *ast.CallExpr:
			analyzeCall(current, fileContext, position.Line, index)

		case *ast.SendStmt:
			index.Metrics["channel_sends"]++

		case *ast.SelectStmt:
			index.Metrics["select_statements"]++

		case *ast.RangeStmt:
			index.Metrics["range_statements"]++

		case *ast.TypeAssertExpr:
			index.Metrics["type_assertions"]++

		case *ast.IndexExpr:
			index.Metrics["index_operations"]++

		case *ast.SliceExpr:
			index.Metrics["slice_expressions"]++

			recordReference(
				"slice",
				"slice_expression",
				fileContext.file,
				position.Line,
				fileContext.function,
				"",
				"Slice expression detected; backing-array sharing requires alias analysis.",
				index,
			)

		case *ast.CompositeLit:
			analyzeCompositeLiteral(current, fileContext, position.Line, index)
		}

		return true
	})
}

// -----------------------------------------------------------------------------
// Assignment analysis
// -----------------------------------------------------------------------------

func analyzeAssignment(
	stmt *ast.AssignStmt,
	fileContext goFileContext,
	index *GoLanguageIndex,
) {

	for _, lhs := range stmt.Lhs {

		switch target := lhs.(type) {

		case *ast.StarExpr:
			index.Metrics["pointer_write_targets"]++

			recordReference(
				"mutation",
				"pointer_write",
				fileContext.file,
				fileContext.fset.Position(lhs.Pos()).Line,
				fileContext.function,
				"",
				expressionString(target.X),
				index,
			)

		case *ast.IndexExpr:
			index.Metrics["indexed_write_targets"]++

			recordReference(
				"mutation",
				"indexed_write",
				fileContext.file,
				fileContext.fset.Position(lhs.Pos()).Line,
				fileContext.function,
				"",
				expressionString(target.X),
				index,
			)

		case *ast.SelectorExpr:
			index.Metrics["field_write_targets"]++

			recordReference(
				"mutation",
				"field_assignment",
				fileContext.file,
				fileContext.fset.Position(lhs.Pos()).Line,
				fileContext.function,
				target.Sel.Name,
				expressionString(target.X),
				index,
			)
		}
	}

	for _, rhs := range stmt.Rhs {
		switch rhs.(type) {
		case *ast.CallExpr:
			index.Metrics["assignment_call_expressions"]++
		case *ast.UnaryExpr:
			index.Metrics["assignment_unary_expressions"]++
		}
	}
}

// -----------------------------------------------------------------------------
// Function call analysis
// -----------------------------------------------------------------------------

func analyzeCall(
	call *ast.CallExpr,
	fileContext goFileContext,
	line int,
	index *GoLanguageIndex,
) {

	name := expressionString(call.Fun)

	switch name {

	case "append":
		index.Metrics["append_calls"]++

		recordReference(
			"slice",
			"append",
			fileContext.file,
			line,
			fileContext.function,
			"append",
			"Append may reuse an existing backing array or allocate a new one.",
			index,
		)

	case "make":
		index.Metrics["make_calls"]++

	case "new":
		index.Metrics["new_calls"]++

	case "copy":
		index.Metrics["copy_calls"]++

	case "delete":
		index.Metrics["delete_calls"]++

		recordReference(
			"map",
			"delete",
			fileContext.file,
			line,
			fileContext.function,
			"delete",
			"Potential map mutation.",
			index,
		)

	case "clear":
		index.Metrics["clear_calls"]++

	case "recover":
		index.Metrics["recover_calls"]++
	}

	if strings.HasPrefix(name, "atomic.") ||
		strings.Contains(name, ".atomic.") {
		index.Metrics["atomic_calls"]++

		recordReference(
			"concurrency",
			"atomic_operation",
			fileContext.file,
			line,
			fileContext.function,
			name,
			"Atomic operation detected; memory-ordering and synchronization semantics require call-site analysis.",
			index,
		)
	}

	if strings.Contains(name, "Lock") ||
		strings.Contains(name, "Unlock") ||
		strings.Contains(name, "RLock") ||
		strings.Contains(name, "RUnlock") {
		index.Metrics["synchronization_calls"]++
	}

	if strings.Contains(name, "Balance") {
		index.Metrics["balance_related_calls"]++

		recordReference(
			"nitro_candidate",
			"balance_related_call",
			fileContext.file,
			line,
			fileContext.function,
			name,
			"Balance-related call detected; protocol reachability must be established by Nitro cartography.",
			index,
		)
	}

	if strings.Contains(name, "Snapshot") ||
		strings.Contains(name, "RevertToSnapshot") {
		index.Metrics["snapshot_related_calls"]++

		recordReference(
			"rollback_candidate",
			"snapshot_related_call",
			fileContext.file,
			line,
			fileContext.function,
			name,
			"Snapshot-related operation detected.",
			index,
		)
	}

	if strings.Contains(name, "Checkpoint") ||
		strings.Contains(name, "Rollback") ||
		strings.Contains(name, "Restore") {
		index.Metrics["checkpoint_or_rollback_calls"]++

		recordReference(
			"rollback_candidate",
			"checkpoint_or_rollback_call",
			fileContext.file,
			line,
			fileContext.function,
			name,
			"Potential checkpoint, rollback or restoration operation.",
			index,
		)
	}
}

// -----------------------------------------------------------------------------
// Composite literal analysis
// -----------------------------------------------------------------------------

func analyzeCompositeLiteral(
	literal *ast.CompositeLit,
	fileContext goFileContext,
	line int,
	index *GoLanguageIndex,
) {

	switch literal.Type.(type) {

	case *ast.MapType:
		index.Metrics["map_composite_literals"]++

	case *ast.ArrayType:
		index.Metrics["array_or_slice_composite_literals"]++

	case *ast.StructType:
		index.Metrics["anonymous_struct_literals"]++
	}

	for _, element := range literal.Elts {
		if _, ok := element.(*ast.KeyValueExpr); ok {
			index.Metrics["key_value_elements"]++
		}
	}

	_ = fileContext
	_ = line
}

// -----------------------------------------------------------------------------
// Import analysis
// -----------------------------------------------------------------------------

func analyzeImport(
	importPath string,
	alias string,
	file string,
	line int,
	index *GoLanguageIndex,
) {

	switch importPath {

	case "unsafe":
		index.Metrics["unsafe_imports"]++

		recordReference(
			"low_level",
			"unsafe_import",
			file,
			line,
			"",
			alias,
			"unsafe imported; actual unsafe operations must be inspected.",
			index,
		)

	case "reflect":
		index.M
