package files

import "errors"

// ErrStorageBudgetExceeded classifies operations rejected by a storage resource budget.
var ErrStorageBudgetExceeded = errors.New("storage operation budget exceeded")

// StorageBudgetError retains a backend's specific error text while permitting
// errors.Is checks against ErrStorageBudgetExceeded through wrapped errors.
type StorageBudgetError string

// Error returns the backend-specific diagnostic.
func (err StorageBudgetError) Error() string { return string(err) }

// Is matches the common storage budget error class.
func (err StorageBudgetError) Is(target error) bool { return target == ErrStorageBudgetExceeded }
