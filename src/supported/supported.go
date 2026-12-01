// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: LicenseRef-NSLv1

// This file is part of the Supported (Supporter) edition of herald and is
// licensed under the Nfrastack Supporter License v1 (NSLv1).
// It is excluded from the Community build. !community.

//go:build !community

// Package supported is the separator between the free Community edition
// (AGPL-3.0-or-later, everything outside this directory) and the non-free
// Supporter edition (NSLv1, this directory).
//
// Supporter-only features live in subpackages here and are pulled into the
// default build via blank import. There are no Supporter-only features yet;
// every build currently behaves as the Community edition.
package supported

import (
	_ "github.com/nfrastack/herald/supported/license"
)
