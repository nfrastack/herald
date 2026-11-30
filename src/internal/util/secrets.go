// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package util

import (
	"os"
	"strings"
)

func ReadSecretValue(value string) string {
	if strings.HasPrefix(value, "file://") {
		filePath := value[7:]

		content, err := os.ReadFile(filePath)
		if err != nil {
			return value
		}

		return strings.TrimSpace(string(content))
	}

	if strings.HasPrefix(value, "env://") {
		envVar := value[6:]

		if envValue := os.Getenv(envVar); envValue != "" {
			return envValue
		}

		return value
	}

	return value
}
