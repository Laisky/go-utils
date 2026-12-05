// Command errflow inventories possible unwrapped error returns in the active Go build.
package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

var builtinError = types.Universe.Lookup("error").Type()

var transitive = flag.Bool("transitive", false, "follow static Go-utils calls to their returned errors")
var strict = flag.Bool("strict-boundaries", false, "fail on unresolved foreign, interface, or non-exempt global origins")

type audit struct {
	functions map[*ssa.Function]bool
	sources   map[string]bool
	returns   int
}

func main() {
	flag.Parse()
	patterns := flag.Args()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadSyntax}, patterns...)
	if err != nil || packages.PrintErrors(pkgs) != 0 || len(pkgs) == 0 {
		fmt.Fprintln(os.Stderr, "could not type-check audit packages", err)
		os.Exit(2)
	}

	prog := ssa.NewProgram(pkgs[0].Fset, ssa.InstantiateGenerics)
	selected := make(map[*types.Package]*packages.Package, len(pkgs))
	for _, p := range pkgs {
		selected[p.Types] = p
	}
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		if prog.Package(p.Types) != nil {
			return
		}
		if selected[p.Types] != nil {
			prog.CreatePackage(p.Types, p.Syntax, p.TypesInfo, true)
		} else {
			prog.CreatePackage(p.Types, nil, nil, true)
		}
	})
	prog.Build()
	a := audit{functions: map[*ssa.Function]bool{}, sources: map[string]bool{}}
	for _, p := range pkgs {
		for _, f := range p.Syntax {
			if !ast.IsGenerated(f) {
				a.sources[p.Fset.Position(f.Pos()).Filename] = true
			}
		}
		for _, obj := range p.TypesInfo.Defs {
			if f, ok := obj.(*types.Func); ok {
				a.add(prog.FuncValue(f))
			}
		}
	}

	var reports []string
	boundaryFindings := 0
	cwd, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	for f := range a.functions {
		for _, b := range f.Blocks {
			for _, inst := range b.Instrs {
				ret, ok := inst.(*ssa.Return)
				if !ok {
					continue
				}
				var causes []string
				for i, v := range ret.Results {
					if types.AssignableTo(f.Signature.Results().At(i).Type(), builtinError) {
						a.returns++
						causes = append(causes, trace(v, map[ssa.Value]bool{})...)
					}
				}
				if len(causes) == 0 {
					continue
				}
				pos := ret.Pos()
				if pos == token.NoPos {
					pos = f.Pos()
				}
				loc := prog.Fset.Position(pos)
				path, err := filepath.Rel(cwd, loc.Filename)
				if err != nil {
					path = loc.Filename
				}
				slices.Sort(causes)
				causes = slices.Compact(causes)
				for _, origin := range causes {
					if unexpectedBoundary(filepath.ToSlash(path), f.Name(), origin) {
						boundaryFindings++
					}
				}
				reports = append(reports, fmt.Sprintf("%s:%d\t%s\t%s", path, loc.Line, f.Name(), strings.Join(causes, "; ")))
			}
		}
	}
	slices.Sort(reports)
	for _, r := range slices.Compact(reports) {
		fmt.Println(r)
	}
	fmt.Fprintf(os.Stderr, "%d packages, %d non-generated source files, %d typed error return slots, %d candidate sites, %d unexpected boundary origins\n", len(pkgs), len(a.sources), a.returns, len(reports), boundaryFindings)
	if *strict && boundaryFindings > 0 {
		os.Exit(1)
	}
}

// unexpectedBoundary preserves only sentinels required verbatim by these Go protocols.
func unexpectedBoundary(path, function, origin string) bool {
	if strings.HasPrefix(origin, "foreign ") || strings.HasPrefix(origin, "interface ") {
		return true
	}
	if !strings.HasPrefix(origin, "global ") {
		return false
	}
	if origin == "global io.EOF" && function == "Read" {
		switch path {
		case "agents/files/mcp_budget.go", "crypto/aes_aead_stream.go", "crypto/aes_stream.go":
			return false
		}
	}
	if origin == "global io/fs.SkipDir" && path == "agents/memory/storage/local/engine_traversal.go" &&
		(function == "handleListWalkEntry" || strings.HasPrefix(function, "listUnlocked$")) {
		return false
	}
	return true
}

// add visits declared functions and their nested closures.
func (a *audit) add(f *ssa.Function) {
	if f == nil || a.functions[f] || !a.sources[f.Prog.Fset.Position(f.Pos()).Filename] {
		return
	}
	a.functions[f] = true
	for _, child := range f.AnonFuncs {
		a.add(child)
	}
}

// trace follows SSA definitions and local named-result stores to the nearest error origin.
func trace(v ssa.Value, seen map[ssa.Value]bool) []string {
	if v == nil || seen[v] {
		return nil
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.Const:
		if x.IsNil() {
			return nil
		}
	case *ssa.Phi:
		var result []string
		for _, edge := range x.Edges {
			result = append(result, trace(edge, seen)...)
		}
		return result
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			return classifyCall(call, x.Index, seen)
		}
		return trace(x.Tuple, seen)
	case *ssa.ChangeInterface:
		return trace(x.X, seen)
	case *ssa.ChangeType:
		return trace(x.X, seen)
	case *ssa.MakeInterface:
		return trace(x.X, seen)
	case *ssa.Call:
		return classifyCall(x, 0, seen)
	case *ssa.UnOp:
		switch addr := x.X.(type) {
		case *ssa.Global:
			return []string{"global " + addr.String()}
		case *ssa.Alloc:
			stores := reachingValues(addr, x.Block(), x, map[*ssa.BasicBlock]bool{})
			var result []string
			for _, stored := range stores {
				result = append(result, trace(stored, seen)...)
			}
			if len(stores) == 0 {
				return []string{"unresolved addressed result"}
			}
			if x.Parent().Recover != nil {
				result = append(result, "inspect deferred writes to named result")
			}
			return result
		}
	case *ssa.Parameter:
		return []string{"incoming " + x.Name()}
	case *ssa.Alloc:
		return []string{"concrete " + types.TypeString(x.Type(), nil)}
	case *ssa.FreeVar:
		return []string{"captured " + x.Name()}
	}
	return []string{fmt.Sprintf("opaque %T: %s", v, v.Name())}
}

// reachingValues follows the most recent local store on each control-flow path.
func reachingValues(addr *ssa.Alloc, block *ssa.BasicBlock, stop ssa.Instruction, seen map[*ssa.BasicBlock]bool) []ssa.Value {
	if block == nil || seen[block] {
		return nil
	}
	seen[block] = true
	inScope := stop == nil
	for i := len(block.Instrs) - 1; i >= 0; i-- {
		inst := block.Instrs[i]
		if inst == stop {
			inScope = true
			continue
		}
		if inScope {
			if store, ok := inst.(*ssa.Store); ok && store.Addr == addr {
				return []ssa.Value{store.Val}
			}
		}
	}
	var result []ssa.Value
	for _, pred := range block.Preds {
		result = append(result, reachingValues(addr, pred, nil, seen)...)
	}
	return result
}

// classifyCall distinguishes stack/context constructors, in-repository forwarding and foreign functions.
func classifyCall(site *ssa.Call, resultIndex int, seen map[ssa.Value]bool) []string {
	call := site.Common()
	f := call.StaticCallee()
	if f == nil {
		if call.Method != nil {
			return []string{"interface " + call.Method.FullName()}
		}
		return []string{"callback or dynamic call"}
	}
	if obj, ok := f.Object().(*types.Func); ok && obj.Pkg() != nil {
		pkg := obj.Pkg().Path()
		name := obj.Name()
		if (pkg == "errors" || pkg == "github.com/Laisky/errors/v2") && name == "Join" {
			values, ok := joinOperands(site)
			if !ok {
				return []string{"inspect dynamic errors.Join causes"}
			}
			var result []string
			for _, value := range values {
				result = append(result, trace(value, seen)...)
			}
			return result
		}
		switch {
		case pkg == "github.com/Laisky/errors/v2":
			switch name {
			case "Wrap", "Wrapf", "WithStack", "WithMessage", "WithMessagef", "New", "Errorf":
				return nil
			}
			return []string{"inspect errors." + name + " causes"}
		case pkg == "fmt" && name == "Errorf":
			return []string{"inspect fmt.Errorf context"}
		case pkg == "github.com/Laisky/go-utils/v7" || strings.HasPrefix(pkg, "github.com/Laisky/go-utils/v7/"):
			if *transitive && f.Blocks != nil {
				return traceReturns(f, resultIndex, seen)
			}
			return []string{"internal " + obj.FullName()}
		}
	}
	if len(f.Blocks) > 0 && f.Parent() != nil {
		if *transitive {
			return traceReturns(f, resultIndex, seen)
		}
		return []string{"local closure " + f.String()}
	}
	return []string{"foreign " + f.String()}
}

// traceReturns follows the selected result position of an analyzable local call.
func traceReturns(f *ssa.Function, index int, seen map[ssa.Value]bool) []string {
	var result []string
	for _, block := range f.Blocks {
		for _, inst := range block.Instrs {
			if ret, ok := inst.(*ssa.Return); ok && index < len(ret.Results) {
				result = append(result, trace(ret.Results[index], seen)...)
			}
		}
	}
	return result
}

// joinOperands retrieves the packed arguments to a static variadic errors.Join call.
func joinOperands(site *ssa.Call) ([]ssa.Value, bool) {
	args := site.Common().Args
	if len(args) != 1 {
		return nil, false
	}
	if c, ok := args[0].(*ssa.Const); ok && c.IsNil() {
		return nil, true
	}
	s, ok := args[0].(*ssa.Slice)
	if !ok {
		return nil, false
	}
	a, ok := s.X.(*ssa.Alloc)
	if !ok {
		return nil, false
	}
	var result []ssa.Value
	for _, ref := range *a.Referrers() {
		addr, ok := ref.(*ssa.IndexAddr)
		if !ok {
			continue
		}
		if addr.Referrers() == nil {
			return nil, false
		}
		for _, use := range *addr.Referrers() {
			st, ok := use.(*ssa.Store)
			if !ok || st.Addr != addr {
				return nil, false
			}
			result = append(result, st.Val)
		}
	}
	return result, len(result) != 0
}
