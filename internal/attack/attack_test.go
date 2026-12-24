package attack

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fecailabs/hark/internal/krb"
)

type recorder struct {
	mu       sync.Mutex
	attempts map[string]int
	inFlight int32
	peak     int32
}

func newRecorder() *recorder {
	return &recorder{attempts: map[string]int{}}
}

func (r *recorder) probe(result Outcome, wait time.Duration) prober {
	return func(user, password string) Outcome {
		n := atomic.AddInt32(&r.inFlight, 1)
		for {
			old := atomic.LoadInt32(&r.peak)
			if n <= old || atomic.CompareAndSwapInt32(&r.peak, old, n) {
				break
			}
		}
		if wait > 0 {
			time.Sleep(wait)
		}
		atomic.AddInt32(&r.inFlight, -1)
		r.mu.Lock()
		r.attempts[user]++
		r.mu.Unlock()
		out := result
		out.User = user
		out.Password = password
		return out
	}
}

func collect() (func(Outcome), *int32) {
	var n int32
	return func(Outcome) { atomic.AddInt32(&n, 1) }, &n
}

func TestRunStopsOnSuccess(t *testing.T) {
	rec := newRecorder()
	handle, emitted := collect()
	runWith(Options{Concurrency: 1}, []Target{{User: "u", Passwords: []string{"a", "b", "c"}}},
		rec.probe(Outcome{Success: true, ValidUser: true}, 0), handle)
	if rec.attempts["u"] != 1 {
		t.Fatalf("attempts = %d, want 1 (stop on first success)", rec.attempts["u"])
	}
	if *emitted != 1 {
		t.Fatalf("emitted = %d, want 1", *emitted)
	}
}

func TestRunContinueAfterSuccess(t *testing.T) {
	rec := newRecorder()
	handle, _ := collect()
	runWith(Options{Concurrency: 1, Continue: true}, []Target{{User: "u", Passwords: []string{"a", "b", "c"}}},
		rec.probe(Outcome{Success: true, ValidUser: true}, 0), handle)
	if rec.attempts["u"] != 3 {
		t.Fatalf("attempts = %d, want 3 (continue tries all)", rec.attempts["u"])
	}
}

func TestRunSafeThreshold(t *testing.T) {
	rec := newRecorder()
	handle, _ := collect()
	runWith(Options{Concurrency: 1, Safe: 2}, []Target{{User: "u", Passwords: []string{"a", "b", "c", "d"}}},
		rec.probe(Outcome{ValidUser: true}, 0), handle)
	if rec.attempts["u"] != 2 {
		t.Fatalf("attempts = %d, want 2 (safe threshold)", rec.attempts["u"])
	}
}

func TestRunStopsOnLockout(t *testing.T) {
	rec := newRecorder()
	handle, _ := collect()
	runWith(Options{Concurrency: 1}, []Target{{User: "u", Passwords: []string{"a", "b", "c"}}},
		rec.probe(Outcome{ValidUser: true, Locked: true}, 0), handle)
	if rec.attempts["u"] != 1 {
		t.Fatalf("attempts = %d, want 1 (stop on lockout)", rec.attempts["u"])
	}
}

func TestRunParallelAcrossUsers(t *testing.T) {
	rec := newRecorder()
	handle, emitted := collect()
	targets := make([]Target, 8)
	for i := range targets {
		targets[i] = Target{User: string(rune('a' + i)), Passwords: []string{"p"}}
	}
	runWith(Options{Concurrency: 4}, targets, rec.probe(Outcome{ValidUser: true}, 20*time.Millisecond), handle)
	if *emitted != 8 {
		t.Fatalf("emitted = %d, want 8", *emitted)
	}
	if rec.peak < 2 {
		t.Fatalf("peak concurrency = %d, want >= 2 (parallel across users)", rec.peak)
	}
	if rec.peak > 4 {
		t.Fatalf("peak concurrency = %d, want <= 4 (respects limit)", rec.peak)
	}
}

func TestRunSerialWithinUser(t *testing.T) {
	rec := newRecorder()
	handle, _ := collect()
	runWith(Options{Concurrency: 4}, []Target{{User: "u", Passwords: []string{"a", "b", "c", "d", "e"}}},
		rec.probe(Outcome{ValidUser: true}, 10*time.Millisecond), handle)
	if rec.peak != 1 {
		t.Fatalf("peak concurrency within one user = %d, want 1 (serial, lockout-safe)", rec.peak)
	}
	if rec.attempts["u"] != 5 {
		t.Fatalf("attempts = %d, want 5", rec.attempts["u"])
	}
}

func TestClassifySuccess(t *testing.T) {
	o := classify("jdoe", "Password1", krb.Reply{IsASRep: true})
	if !o.Success || !o.ValidUser {
		t.Fatalf("got %+v", o)
	}
}

func TestClassifyWrongPassword(t *testing.T) {
	o := classify("jdoe", "bad", krb.Reply{IsError: true, ErrorCode: krb.ErrPreAuthFailed})
	if o.Success || !o.ValidUser {
		t.Fatalf("got %+v", o)
	}
}

func TestClassifyLocked(t *testing.T) {
	o := classify("jdoe", "bad", krb.Reply{IsError: true, ErrorCode: krb.ErrClientRevoked})
	if !o.Locked || !o.ValidUser {
		t.Fatalf("got %+v", o)
	}
}

func TestClassifyUnknownUser(t *testing.T) {
	o := classify("ghost", "x", krb.Reply{IsError: true, ErrorCode: krb.ErrPrincipalUnknown})
	if !o.Unknown || o.ValidUser {
		t.Fatalf("got %+v", o)
	}
}
