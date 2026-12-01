// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: LicenseRef-NSLv1

// This file is part of the Supported (Supporter) edition of herald and is
// licensed under the Nfrastack Supporter License v1 (NSLv1).
// It is excluded from the Community build. !community.

//go:build !community

// Package audit implements the Supporter-only record-change audit log: every
// completed record write or removal (and every failure) is appended as JSON
// to audit.log in the state directory. The sink is best-effort by design -
// audit problems are reported to the main log but never break the write path.
package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	agplaudit "github.com/nfrastack/herald/internal/audit"
	"github.com/nfrastack/herald/internal/config"
	"github.com/nfrastack/herald/internal/log"
)

var (
	mu          sync.Mutex
	configured  bool
	auditLogger = log.NewScopedLogger("[audit]", "")
)

// Setup installs the file sink. Safe to call repeatedly; only the first call
// with a usable state directory takes effect.
func Setup(cfg *config.ConfigFile) {
	mu.Lock()
	defer mu.Unlock()
	if configured {
		return
	}
	if cfg == nil {
		return
	}
	dir := cfg.ResolveStateDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		auditLogger.With("action", "audit.setup").Warn("state dir unavailable, audit log disabled: %v", err)
		return
	}
	path := filepath.Join(dir, "audit.log")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		auditLogger.With("action", "audit.setup").Warn("audit log disabled, cannot open %s: %v", path, err)
		return
	}
	configured = true
	auditLogger.With("action", "audit.setup").Debug("audit log: %s", path)
	agplaudit.Sink = func(e agplaudit.Entry) {
		line, err := json.Marshal(e)
		if err != nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if _, err := f.Write(append(line, '\n')); err != nil {
			auditLogger.With("action", "audit.write").Warn("audit log write failed: %v", err)
		}
	}
}
