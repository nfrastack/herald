// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package parsers

import (
	"github.com/nfrastack/herald/internal/input/common"

	"encoding/json"
	"fmt"
)

func ParseStructuredJSON(data []byte) ([]common.FileRecord, error) {
	var file StructuredFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("failed to parse structured JSON: %w", err)
	}

	return convertStructuredToFileRecords(file)
}
