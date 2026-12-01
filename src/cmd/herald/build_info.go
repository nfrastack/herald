// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"strings"
)

func bannerLine() string {
	s := fmt.Sprintf("herald %s | build=%s mode=%s", Version, buildEdition, runtimeMode())
	if c := displayCommit(); c != "" && c != "unknown" && !strings.Contains(Version, c) {
		s += " commit=" + c
	}
	return s + " | © 2026 Nfrastack https://nfrastack.com"
}

func displayCommit() string {
	if len(buildCommit) > 7 {
		return buildCommit[:7]
	}
	return buildCommit
}
