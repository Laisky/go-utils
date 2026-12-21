package utils

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/Laisky/zap"
	"golang.org/x/sync/errgroup"

	"github.com/Laisky/go-utils/v7/log"
)

// RaceErr runs every function in gs concurrently and returns the error of the
// first one to finish (nil when it succeeded); the others keep running in the
// background and their results are discarded. It returns an error when gs is
// empty instead of blocking forever.
func RaceErr(gs ...func() error) (err error) {
	if len(gs) == 0 {
		return errors.New("no functions to race")
	}

	// A buffered channel cannot lose the first result, unlike a condition
	// variable signaled before the waiter starts waiting. Slower functions
	// still run to completion and drop their results into the buffer.
	results := make(chan error, len(gs))
	for _, g := range gs {
		go func() {
			results <- g()
		}()
	}

	return errors.WithStack(<-results)
}

// RaceErrWithCtx runs every function in gs concurrently with a context that is
// canceled once the first one finishes, and returns its result, wrapping a non-nil error. It
// returns the wrapped context error when ctx ends before any function
// finishes, and an error when gs is empty instead of blocking forever.
func RaceErrWithCtx(ctx context.Context, gs ...func(context.Context) error) error {
	if len(gs) == 0 {
		return errors.New("no functions to race")
	}

	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	resultCh := make(chan error, 1)
	for _, g := range gs {
		g := g
		go func() {
			select {
			case <-ctx.Done():
				return
			default:
			}

			err := g(ctx)
			select {
			case resultCh <- err:
			default:
			}

			cancel()
		}()
	}

	// Racers skip running once ctx is done, so also stop waiting when the
	// caller's context ends; a result that is already available wins.
	select {
	case err := <-resultCh:
		return errors.Wrap(err, "run racing function")
	case <-parent.Done():
		select {
		case err := <-resultCh:
			return errors.Wrap(err, "run racing function")
		default:
		}
		return errors.Wrap(parent.Err(), "race canceled")
	}
}

// RunWithTimeout run func with timeout
func RunWithTimeout(timeout time.Duration, f func() error) error {
	return RaceErr(f, func() error {
		time.Sleep(timeout)
		return nil
	})
}

// WaitComplete wait all goroutines complete or ctx canceled,
// returns the first non-nil error (if any) from them,
// or return ctx.Err() if ctx canceled.
func WaitComplete(ctx context.Context, goros ...func(ctx context.Context) error) (err error) {
	var pool errgroup.Group
	for _, g := range goros {
		g := g
		pool.Go(func() error {
			return g(ctx)
		})
	}

	alldone := make(chan struct{})
	go func() {
		defer close(alldone)
		err = pool.Wait()
	}()

	select {
	case <-alldone:
		if err != nil {
			return errors.WithStack(err)
		}
		return nil
	case <-ctx.Done():
		// if alldone and ctx finished at the same time,
		// the select will random choose one.
		// double check if alldone is finished.
		select {
		case <-alldone:
			if err != nil {
				return errors.WithStack(err)
			}
			return nil
		default:
			return errors.WithStack(ctx.Err())
		}
	}
}

// const (
// 	defaultLaiskyRemoteLockTokenUserKey    = "uid"
// 	defaultLaiskyRemoteLockAuthCookieName  = "general"
// 	defaultLaiskyRemoteLockTimeout         = 5 * time.Second
// 	defaultLaiskyRemoteLockRenewalDuration = 10 * time.Second
// 	defaultLaiskyRemoteLockRenewalInterval = 1 * time.Second
// 	defaultLaiskyRemoteLockIsRenewal       = false
// 	defaultLaiskyRemoteLockMaxRetry        = 3
// )

// Mutex mutex that support unblocking lock
type Mutex struct {
	l uint32
}

// NewMutex create new mutex
func NewMutex() *Mutex {
	return &Mutex{
		l: 0,
	}
}

// TryLock return true if succeed locked
func (m *Mutex) TryLock() bool {
	return atomic.CompareAndSwapUint32(&m.l, 0, 1)
}

// IsLocked return true if is locked
func (m *Mutex) IsLocked() bool {
	return atomic.LoadUint32(&m.l) == 1
}

// TryRelease return true if succeed release
func (m *Mutex) TryRelease() bool {
	return atomic.CompareAndSwapUint32(&m.l, 1, 0)
}

// ForceRelease force release lock
func (m *Mutex) ForceRelease() {
	atomic.StoreUint32(&m.l, 0)
}

// SpinLock blocks until it acquires the lock or the timeout elapses.
// step controls the sleep duration between attempts, and timeout sets the maximum wait.
func (m *Mutex) SpinLock(step, timeout time.Duration) {
	start := time.Now()
	for {
		if m.TryLock() || time.Since(start) > timeout {
			return
		}
		time.Sleep(step)
	}
}

// ExpiredRLock Lock with expire time
type ExpiredRLock struct {
	m *LRUExpiredMap[*sync.RWMutex]
}

// NewExpiredRLock new ExpiredRLock
func NewExpiredRLock(ctx context.Context, exp time.Duration) (el *ExpiredRLock, err error) {
	el = &ExpiredRLock{}
	el.m, err = NewLRUExpiredMap(ctx, exp, func() *sync.RWMutex {
		return &sync.RWMutex{}
	})
	err = errors.Wrap(err, "new expired rlock")
	return
}

// GetLock get lock
func (e *ExpiredRLock) GetLock(key string) *sync.RWMutex {
	return e.m.Get(key)
}

// RWManagerInterface auto create rwlock if not exists
type RWManagerInterface interface {
	RLock(name string)
	Lock(name string)
	RUnlock(name string)
	Unlock(name string)
}

// RWManager auto create rwlock if not exists
type RWManager struct {
	m sync.Map
}

// RLock rlock lock by name
func (m *RWManager) RLock(name string) {
	mu, ok := m.m.Load(name)
	if !ok {
		mu, _ = m.m.LoadOrStore(name, &sync.RWMutex{})
	}

	mu.(*sync.RWMutex).RLock() //nolint:forcetypeassert
}

// Lock lock by name
func (m *RWManager) Lock(name string) {
	mu, ok := m.m.Load(name)
	if !ok {
		mu, _ = m.m.LoadOrStore(name, &sync.RWMutex{})
	}

	mu.(*sync.RWMutex).Lock() //nolint:forcetypeassert
}

// RUnlock runlock by name
func (m *RWManager) RUnlock(name string) {
	mu, ok := m.m.Load(name)
	if !ok {
		log.Shared.Panic("lock not exists", zap.String("name", name))
	}

	mu.(*sync.RWMutex).RUnlock() //nolint:forcetypeassert
}

// Unlock unlock by name
func (m *RWManager) Unlock(name string) {
	mu, ok := m.m.Load(name)
	if !ok {
		log.Shared.Panic("lock not exists", zap.String("name", name))
	}

	mu.(*sync.RWMutex).Unlock() //nolint:forcetypeassert
}

// FLock lock by file
type FLock interface {
	Lock() error
	Unlock() error
}

type flock struct {
	fpath string
	fd    int
}
