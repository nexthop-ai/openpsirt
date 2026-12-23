// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Package analyticsapi holds the operations that report across builds and
// products, and the exports that hand the same lists over as files.
package analyticsapi

import (
	"github.com/danielgtaylor/huma/v2"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
)

// Register adds the operations that report across builds and products, and the
// exports that hand the same lists over as files.
func Register(api huma.API, in core.Deps) {
	registerInventoryChanges(api, in)
	// Which names two builds differ on, and the same as a file.
	registerInventoryComparison(api, in)
	registerInventoryComparisonExport(api, in)
	// What a build ships, with the vendor and license of each component.
	registerComponentLicenses(api, in)
	registerComponentLicenseGroups(api, in)
	registerComponentLicensesExport(api, in)
	// One product's own page.
	registerOverview(api, in)
	registerLastUploads(api, in)
	registerLastUploadsExport(api, in)
	registerCodeFindingSeries(api, in)
	registerComponentCodeFindings(api, in)
	registerOutOfSupport(api, in)
	registerPublished(api, in)
	registerAudit(api, in)
	registerRemediation(api, in)
	registerNotes(api, in)
	registerCarrying(api, in)
	registerDue(api, in)
	registerExport(api, in)
	registerAnywhereExport(api, in)
	// The three lists that could be read and not taken away.
	registerMoreExports(api, in)
	registerRegister(api, in)
	registerCompliance(api, in)
	registerAnalytics(api, in)
	registerMeasures(api, in)
	// Charts drawn from checked queries, their files and the catalog.
	registerQuery(api, in)
	registerCounted(api, in)
	registerQueries(api, in)
	registerEffort(api, in)
	registerCarry(api, in)
	registerIssueDocument(api, in)
}
