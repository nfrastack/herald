// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package parsers

import (
	"github.com/nfrastack/herald/internal/input/common"

	"fmt"

	"gopkg.in/yaml.v3"
)

func ParseStructuredYAML(data []byte) ([]common.FileRecord, error) {
	var file StructuredFile
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("failed to parse structured YAML: %w", err)
	}

	return convertStructuredToFileRecords(file)
}
