// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: LicenseRef-NSLv1

// This file is part of the Supported (Supporter) edition of herald and is
// licensed under the Nfrastack Supporter License v1 (NSLv1).
// It is excluded from the Community build. !community.

//go:build !community

package license

import (
	"context"
	"fmt"

	"github.com/nfrastack/herald/internal/license"
	"github.com/nfrastack/herald/internal/log"
)

func NoteServerVerdict(licenseID string, revoked bool) {
	if licenseID == "" {
		return
	}
	if err := MarkRevoked(licenseID, revoked); err != nil {
		log.NewScopedLogger("license", "").With("error", err.Error()).Debug("could not persist revocation verdict")
		return
	}
	if !revoked {
		log.NewScopedLogger("license", "").With("license_id", licenseID).Debug("server reports license valid - revocation state cleared")
		return
	}
	log.NewScopedLogger("license", "").With("license_id", licenseID).Warn("the server reports this license has been revoked - supporter features are now disabled. contact nfrastack for renewal.")
}

func PrintRevocationStatus(lic *license.License) {
	status, err := CheckRevocation(context.Background(), lic.LicenseID, "", "")
	switch {
	case status != nil && status.Revoked:
		_ = MarkRevoked(lic.LicenseID, true)
		fmt.Println("  status  : REVOKED - supporter features are disabled")
	case err != nil:
	default:
		_ = MarkRevoked(lic.LicenseID, false)
	}
}
