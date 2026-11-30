// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !community

package main

const buildEdition = "supported"

func editionLabel() string {
	return "Supported (AGPL-3.0-or-later + NSLv1)"
}
