// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package license

import "github.com/nfrastack/herald/internal/log"

func Notice(feature string, c FeatureState) {
	if c.Reason == "" {
		c.Reason = "no license installed"
	}
	log.NewScopedLogger("license", "").With("feature", feature, "reason", c.Reason).Warn("feature is not available in the Community edition")
}
