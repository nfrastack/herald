// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: LicenseRef-NSLv1

// This file is part of the Supported (Supporter) edition of herald and is
// licensed under the Nfrastack Supporter License v1 (NSLv1).
// It is excluded from the Community build. !community.

//go:build !community

package license

import (
	"fmt"

	"github.com/nfrastack/herald/internal/license"
)

func PrintRevocationWarning() {
	fmt.Println("WARNING: This license has been revoked - contact support (support@nfrastack.com).")
}

func RevokedEditionLine(lic *license.License) string {
	if lic != nil && lic.LicenseID != "" && IsRevokedCached(lic.LicenseID) {
		return "edition: community | license revoked - supporter features disabled"
	}
	return ""
}

func RevokedRuntimeNote(lic *license.License) string {
	if lic != nil && lic.LicenseID != "" && IsRevokedCached(lic.LicenseID) {
		return "license revoked - running in community mode"
	}
	return ""
}
