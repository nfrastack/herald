// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package remote

import (
	"github.com/nfrastack/herald/internal/output"
)

func init() {
	output.RegisterFormat("remote", NewRemoteFormat)
}
