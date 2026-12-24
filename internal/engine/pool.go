package engine

import (
	"sync"
	"time"
)

func Run[T any](items []T, concurrency int, delay time.Duration, fn func(T)) {
	if concurrency < 1 {
		concurrency = 1
	}
	queue := make(chan T)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range queue {
				fn(item)
				if delay > 0 {
					time.Sleep(delay)
				}
			}
		}()
	}
	for _, item := range items {
		queue <- item
	}
	close(queue)
	wg.Wait()
}
