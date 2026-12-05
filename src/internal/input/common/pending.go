// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package common

import (
	"sync"
	"time"
)

type Pending struct {
	FQDNs    map[string]bool
	Payload  any
	Deadline time.Time
}

type RemovalTracker struct {
	mu    sync.Mutex
	items map[string]Pending
}

func NewRemovalTracker() *RemovalTracker {
	return &RemovalTracker{items: make(map[string]Pending)}
}

func (t *RemovalTracker) Schedule(id string, fqdns map[string]bool, payload any, after time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items[id] = Pending{FQDNs: fqdns, Payload: payload, Deadline: time.Now().Add(after)}
}

func (t *RemovalTracker) Cancel(fqdns map[string]bool) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for id, pr := range t.items {
		for f := range pr.FQDNs {
			if fqdns[f] {
				delete(t.items, id)
				n++
				break
			}
		}
	}
	return n
}

func (t *RemovalTracker) CollectDue(now time.Time) []Pending {
	t.mu.Lock()
	defer t.mu.Unlock()
	var due []Pending
	for id, pr := range t.items {
		if !now.Before(pr.Deadline) {
			due = append(due, pr)
			delete(t.items, id)
		}
	}
	return due
}

func (t *RemovalTracker) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.items)
}
