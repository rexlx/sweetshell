package internal

import "sync"

// RingBuffer is a thread-safe, fixed-size circular buffer for Stat entries.
// Once full, adding a new element overwrites the oldest element, guaranteeing
// O(1) bounded memory usage regardless of how long the application runs.
type RingBuffer struct {
	mu       sync.RWMutex
	capacity int
	entries  []Stat
	head     int // next write position
	count    int // number of valid entries currently stored (<= capacity)
}

// NewRingBuffer creates a new ring buffer with the specified capacity.
// If capacity <= 0, a default capacity of 100 is used.
func NewRingBuffer(capacity int) *RingBuffer {
	if capacity <= 0 {
		capacity = 100
	}
	return &RingBuffer{
		capacity: capacity,
		entries:  make([]Stat, capacity),
	}
}

// Add pushes a Stat into the ring buffer, overwriting the oldest entry if full.
func (rb *RingBuffer) Add(stat Stat) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	rb.entries[rb.head] = stat
	rb.head = (rb.head + 1) % rb.capacity
	if rb.count < rb.capacity {
		rb.count++
	}
}

// GetAll returns a snapshot of all stored entries in chronological order (oldest to newest).
func (rb *RingBuffer) GetAll() []Stat {
	rb.mu.RLock()
	defer rb.mu.RUnlock()

	result := make([]Stat, rb.count)
	if rb.count == 0 {
		return result
	}

	if rb.count < rb.capacity {
		copy(result, rb.entries[:rb.count])
		return result
	}

	// Buffer is full: oldest item is at head
	n := copy(result, rb.entries[rb.head:])
	copy(result[n:], rb.entries[:rb.head])
	return result
}

// Clear resets the ring buffer.
func (rb *RingBuffer) Clear() {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.head = 0
	rb.count = 0
	rb.entries = make([]Stat, rb.capacity)
}

// Capacity returns the maximum capacity of the ring buffer.
func (rb *RingBuffer) Capacity() int {
	return rb.capacity
}

// Len returns the current number of items in the ring buffer.
func (rb *RingBuffer) Len() int {
	rb.mu.RLock()
	defer rb.mu.RUnlock()
	return rb.count
}
