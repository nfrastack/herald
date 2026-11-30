// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package common

import (
	"github.com/nfrastack/herald/internal/log"
)

func CreateScopedLogger(providerType, profileName string, options map[string]string) *log.ScopedLogger {
	logLevel := options["log_level"]
	logPrefix := BuildLogPrefix(providerType, profileName)

	scopedLogger := log.NewScopedLogger(logPrefix, logLevel)

	if logLevel != "" {
		scopedLogger.With("action", "provider.init").Info("log_level set to: '%s'", logLevel)
	}

	return scopedLogger
}
