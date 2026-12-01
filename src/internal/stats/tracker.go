// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package stats

import (
	"sort"
	"strings"
	"sync"
)

// how many record writes/deletes each output performed since startup, split ok/fail.
var (
	trackMu sync.Mutex
	trackOK = map[string]int64{}
	trackNG = map[string]int64{}
)

// records one DNS mutation against an output type and counts failures
func NoteOperation(typ string, ok bool) {
	typ = strings.ToLower(strings.TrimSpace(typ))
	if typ == "" {
		typ = outOther
	}
	trackMu.Lock()
	defer trackMu.Unlock()
	if ok {
		trackOK[typ]++
	} else {
		trackNG[typ]++
	}
}

// "type:detail:ok/fail"
func writesCode() string {
	trackMu.Lock()
	defer trackMu.Unlock()
	ok := map[string]int64{}
	ng := map[string]int64{}
	for k, v := range trackOK {
		ok[trackerTypeCode(k)] += v
	}
	for k, v := range trackNG {
		ng[trackerTypeCode(k)] += v
	}
	keys := map[string]bool{}
	for k := range ok {
		keys[k] = true
	}
	for k := range ng {
		keys[k] = true
	}
	if len(keys) == 0 {
		return ""
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Slice(sorted, func(a, b int) bool { return numLess(sorted[a], sorted[b]) })
	parts := make([]string, 0, len(sorted))
	for _, k := range sorted {
		parts = append(parts, k+":"+itoa64(ok[k])+"/"+itoa64(ng[k]))
	}
	return strings.Join(parts, ",")
}
