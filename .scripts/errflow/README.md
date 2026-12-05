# Error-origin audit

Build the isolated analyzer, then run it from the repository root:

```sh
(cd .scripts/errflow && GOWORK=off go build -o /tmp/go-utils-errflow .)
/tmp/go-utils-errflow -transitive -strict-boundaries ./... > /tmp/go-utils-errors-linux.tsv
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  /tmp/go-utils-errflow -transitive -strict-boundaries ./... > /tmp/go-utils-errors-windows.tsv
```

It type-checks non-test Go packages for the selected build, walks SSA returns
(including named results and nested functions), traces phis and reaching local
stores, follows statically known local calls with `-transitive`, and inspects
the individual operands of a statically packed `errors.Join`. A wrapped cause
stops traversal at its contextual wrapper. Generated source is excluded.
`-strict-boundaries` fails for traced foreign calls, interface methods or
unapproved global origins. Exact `io.EOF` on the named Reader methods and
`fs.SkipDir` in the named WalkDir implementation are specific exceptions.
Both are required by their Go protocols.

All other rows are **review candidates**, not claims of unwrapped errors.
Callback targets, concrete error constructors and `Unwrap` methods, opaque
addressed values, dynamic join slices, alternate build tags, and named results
modified via a deferred callback require interpretation. The tool is not a
whole-program guarantee; it reports these cases rather than treating unknowns
as clean. The normal product module and CI configuration are unchanged.
