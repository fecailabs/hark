package engine

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunVisitsAll(t *testing.T) {
	items := make([]int, 100)
	for i := range items {
		items[i] = i
	}
	var count int64
	var mu sync.Mutex
	seen := make(map[int]bool)
	Run(items, 8, 0, func(i int) {
		atomic.AddInt64(&count, 1)
		mu.Lock()
		seen[i] = true
		mu.Unlock()
	})
	if count != 100 {
		t.Fatalf("count = %d", count)
	}
	if len(seen) != 100 {
		t.Fatalf("seen = %d", len(seen))
	}
}

func TestRunConcurrencyFloor(t *testing.T) {
	var count int64
	Run([]int{1, 2, 3}, 0, time.Millisecond, func(int) {
		atomic.AddInt64(&count, 1)
	})
	if count != 3 {
		t.Fatalf("count = %d", count)
	}
}

func TestNonceNonNegative(t *testing.T) {
	for i := 0; i < 1000; i++ {
		if Nonce() < 0 {
			t.Fatal("negative nonce")
		}
	}
}
