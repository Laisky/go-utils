// Package fault lets this module's tests fail or stop a storage operation at
// named steps. A hook travels in a request context, so it needs no global state
// and code outside agents/memory cannot install one.
package fault

import "context"

type hookKey struct{}

// Hook observes one step; a returned error replaces that step's result.
type Hook func(step, target string) error

// With returns a context whose storage operations report their steps to hook.
func With(ctx context.Context, hook Hook) context.Context {
	return context.WithValue(ctx, hookKey{}, hook)
}

// Check reports a step to the context's hook and returns the injected error, or
// nil without a hook.
func Check(ctx context.Context, step, target string) error {
	if hook, ok := ctx.Value(hookKey{}).(Hook); ok {
		return hook(step, target)
	}
	return nil
}
