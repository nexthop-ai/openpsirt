// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/uptrace/bun"
)

// Declaring carries what the catalog endpoints run on.
//
// Everything a scan is filed against is declared before it can be targeted, so
// this has to be reachable from whatever cuts a branch — a step that can only
// be done by hand is the step every pipeline works around.
type Declaring struct {
	// DB is the database a declaration and the record of it are written on, in
	// one transaction.
	DB *database.DB
	// Store is built over whatever handle the caller is writing on: the
	// transaction, where a declaration is being made, and the pooled handle
	// where it is only being read.
	Store  func(bun.IDB) *catalog.Store
	Logger *slog.Logger
	// Findings and Scans answer what is open against a catalog entry and
	// when it was last scanned. A list of names alone makes somebody open
	// every row to find out whether there is anything behind it, which is the
	// question the list exists to answer.
	Findings func() *finding.Store
	Scans    func() *ingest.Store
	// RewriteDeadlines queues the rewrite of what is already open, in the
	// transaction moving a product's or a release's policy. Moving what a
	// product triages, or when it goes out of support, moves what is on a
	// clock at all, so it invalidates stored deadlines for the reason
	// changing a window does, and goes through the same queued rewrite.
	RewriteDeadlines func(ctx context.Context, tx bun.IDB) error
}

// Handle is the database a read-only route builds its store over.
func (d Declaring) Handle() bun.IDB {
	return d.DB.DB
}

// In is d over the database and logger ctx's request is answered with, where
// it carries them.
func (d Declaring) In(ctx context.Context) Declaring {
	in := Of(ctx, Deps{DB: d.DB, Logger: d.Logger})
	d.DB, d.Logger = in.DB, in.Logger
	db := in.DB
	if d.Findings != nil {
		d.Findings = func() *finding.Store { return finding.NewStore(db.DB) }
	}
	if d.Scans != nil {
		d.Scans = func() *ingest.Store { return ingest.NewStore(db.DB) }
	}
	return d
}

// ProductBody is a product as the API states it.
type ProductBody struct {
	Name        string `json:"name" minLength:"1" maxLength:"191" doc:"The name scans use for this product"`
	DisplayName string `json:"display_name,omitempty" maxLength:"191" doc:"The display name. Defaults to the name"`
	// Branches is the lines the product holds, so a catalog states what exists
	// rather than making somebody open each row to find out. Counts of
	// what is open are issues at components, the way the findings list
	// counts, so the two agree; a declaration returns them as zero because
	// it has just been made.
	Branches int `json:"branches,omitempty" doc:"The number of branches declared"`
	Tags     int `json:"tags,omitempty" doc:"The number of tags declared"`
	Variants int `json:"variants,omitempty" doc:"The number of variants declared"`
	// Counting what is open is the expensive half of a catalog read: a list of
	// two products takes 0.39s against 1ms for a liveness probe, and it scales
	// with the findings rather than with the rows. So it is asked for rather
	// than always done, and a pointer so that "nobody asked" and "none open"
	// are different answers — a screen drawing an unasked-for count as zero
	// reports a clean product.
	Open *int `json:"open,omitempty" doc:"Issues open against it, counted at components rather than at every occurrence. Absent unless counts were asked for"`
	// LastScanAt is absent where nothing has ever been filed against any of
	// this product's builds.
	LastScanAt string `json:"last_scan_at,omitempty" doc:"The moment a scan last arrived for any of its builds"`
	// MinimumSeverity is the least severity this product triages, where it has
	// said something of its own. Absent means it follows the deployment, which
	// is a different statement from stating the same word — a product that
	// stated it would stop following when the deployment changed its mind.
	MinimumSeverity MinimumSeverityWord `json:"minimum_severity,omitempty" doc:"The product's own minimum severity, where it says something other than the deployment. Absent means it follows the deployment"`
	// PairShare and PairApprovers are this product's own thresholds for one
	// pair agreeing to each other's work, where it states them. Absent follows
	// the deployment.
	PairShare     int `json:"pair_share,omitempty" doc:"The share of this product's agreements, as a percentage, at which one pair agreeing to each other's work is raised with administrators, where the product states its own. Absent means it follows the deployment"`
	PairApprovers int `json:"pair_approvers,omitempty" doc:"The fewest people who may approve in this product for one pair's share to be raised, where the product states its own. Absent means it follows the deployment"`
	// OwnPackages is the package identifier prefixes naming the product's own
	// operating system packages.
	// Nil is unset, and empty names none.
	OwnPackages *[]string `json:"own_packages,omitempty" doc:"The package identifier prefixes naming this product's own operating system packages, such as pkg:deb/sonic/. A component one of them installs is judged on its own; one any other operating system package installs is judged through that package. Empty names none, so every operating system package is built elsewhere. Absent is unset: nothing is judged through a package"`
	// Publishes says this product's security documents are served to anybody,
	// where the deployment publishes at all.
	Publishes bool `json:"publishes,omitempty" doc:"Whether this product's security documents are served to anybody who asks, without signing in, where the deployment publishes at all"`
	// EndOfLife is when support ends for every release that has not stated its
	// own. Absent means nothing has said one, which reads as supported.
	EndOfLife string `json:"end_of_life,omitempty" doc:"The date support ends for releases that have not stated their own, as YYYY-MM-DD"`
}

// EndOfLifeBody is when something goes out of support.
type EndOfLifeBody struct {
	// On is the date, written as a calendar date rather than a moment: support
	// ends on a day. Empty clears it — for a release that means following its
	// product again, and for a product that means nothing has said one.
	On string `json:"on" pattern:"^(\\d{4}-\\d{2}-\\d{2})?$" doc:"The date support ends, as YYYY-MM-DD, or empty to clear it"`
}

// PairThresholdsBody is a product's own thresholds for one pair agreeing to
// each other's work.
type PairThresholdsBody struct {
	Share     int `json:"share,omitempty" minimum:"0" maximum:"100" doc:"The share of this product's agreements, as a percentage, at which one pair agreeing to each other's work is raised with administrators. Zero or left off follows the deployment"`
	Approvers int `json:"approvers,omitempty" minimum:"0" maximum:"10000" doc:"The fewest people who may approve here for one pair's share to be raised. Zero or left off follows the deployment"`
}

// PackageNamespaceBody is one namespace of operating system packages a build
// holds.
type PackageNamespaceBody struct {
	Prefix     string `json:"prefix" doc:"The package identifier prefix naming the namespace, such as pkg:deb/debian/"`
	Components int    `json:"components" doc:"How many of the build's components sit in the namespace"`
}

// OwnPackagesBody is the package identifier prefixes naming a product's own
// operating system packages.
type OwnPackagesBody struct {
	Prefixes []string `json:"prefixes" maxItems:"50" doc:"Each a package identifier of a deb, rpm or apk package, a path ending in a slash such as pkg:deb/sonic/, or a start of a name ending in an asterisk such as pkg:deb/debian/sonic-*. Matched without regard to capitals, at any version. Empty names none, so every operating system package is built elsewhere"`
}

// CountedOr is a stated threshold, or zero where the product follows the
// deployment.
func CountedOr(n *int) int {
	if n == nil {
		return 0
	}
	return *n
}

// PublicationBody is whether a product's security documents are served to
// anybody.
type PublicationBody struct {
	Publishes bool `json:"publishes" doc:"Whether this product's security documents are served to anybody who asks, without signing in"`
}

// MinimumSeverityBody is what a product considers worth triaging.
type MinimumSeverityBody struct {
	// MinimumSeverity is the least severity worth triaging here, "everything" for a
	// product that hides nothing, or empty to follow the deployment.
	MinimumSeverity minimumSeverityOrClear `json:"minimum_severity" doc:"The least severity worth triaging here, \"everything\" to hide nothing, or empty to follow the deployment"`
}

// BranchOrTagBody is a branch or a tag.
type BranchOrTagBody struct {
	Name string `json:"name" minLength:"1" maxLength:"191" doc:"The name scans use for this branch or tag"`
	// DisplayName is the same name as it was typed. It is stored beside the
	// matched one at every level, and absent here a correction that moved only
	// the capitals wrote a value nothing could read.
	DisplayName string   `json:"display_name,omitempty" doc:"The same name as it was spelled. Absent where it is the name itself"`
	Kind        LineKind `json:"kind" doc:"Whether this line moves. A branch is rebuilt; a tag never changes"`
	// Parent is the branch a tag was cut from, which is what lets a branch be
	// compared against its last release.
	Parent string `json:"parent,omitempty" doc:"For a tag, the branch it was cut from"`
	// ReleasedOn is the day a tag actually went out, where somebody said. It
	// orders the release-over-release chart, because the day a release was
	// recorded here is an accident of administration.
	ReleasedOn string `json:"released_on,omitempty" doc:"For a tag, the day it went out, as YYYY-MM-DD. Absent where nobody has said, and the day it was declared here stands in"`
	// Retired appears only where the list was asked for retired rows, which
	// is a caller resolving a name rather than offering a choice.
	Retired bool `json:"retired,omitempty" doc:"Whether it has been taken out of use. Nothing filed against it is affected and no new scan is accepted"`
	// Open and LastScanAt, for the same reason the product list carries them:
	// a line that has stopped being built looks identical to a healthy one
	// until somebody opens it.
	Open       *int   `json:"open,omitempty" doc:"Issues open against it, counted at components rather than at every occurrence. Absent unless counts were asked for"`
	LastScanAt string `json:"last_scan_at,omitempty" doc:"The moment a scan last arrived for any build of it"`
	// EndOfLife is the date support ends and whether this release stated it.
	// Absent with Inherited set means it follows its product; absent with
	// neither means nothing has said one anywhere.
	EndOfLife string `json:"end_of_life,omitempty" doc:"The date support ends, as YYYY-MM-DD"`
	// EndOfLifeInherited says the date shown came from the product rather than
	// from this release. Following a date and stating the same one are
	// different things: a release that stated it would stop following.
	EndOfLifeInherited bool `json:"end_of_life_inherited,omitempty" doc:"The date shown is the product's, not this release's own"`
}

// VariantBody is one of the ways a branch or tag is built.
type VariantBody struct {
	Name string `json:"name" minLength:"1" maxLength:"191" doc:"The name scans use for this build of the branch or tag"`
	// DisplayName is the same name as it was typed, for the reason the branch or tag
	// body carries one.
	DisplayName string `json:"display_name,omitempty" doc:"The same name as it was spelled. Absent where it is the name itself"`
	// CustomerFacing is a pointer so that leaving it out is not the same as
	// saying no. An unclassified artifact should rank as though it ships,
	// which means the default is yes and silence must not read as a denial.
	CustomerFacing *bool `json:"customer_facing,omitempty" doc:"Whether this reaches customers. Defaults to yes"`
	Open           *int  `json:"open,omitempty" doc:"Issues open against it here, counted at components rather than at every occurrence. Absent unless counts were asked for"`
	// Retired is absent while a variant is in use, which is every row of the
	// product's own list. It is set on a release's list, which keeps naming
	// what the release was built as after the variant is taken out of use.
	Retired bool `json:"retired,omitempty" doc:"Whether it has been taken out of use. A release still lists what it was built as"`
}

// DeclaredOutput reports what a declaration did.
type DeclaredOutput[T any] struct {
	Status int
	Body   declared[T]
}

type declared[T any] struct {
	// Created says whether this declaration made something. Declaring the same
	// thing twice succeeds, so a caller that needs to know reads this.
	Created bool `json:"created"`
	Item    T    `json:"item"`
}

type ListOutput[T any] struct {
	Body listBody[T]
}

// CountedListOutput is a page of a list that always states its total, zero
// included, so a caller can tell an empty page from a list with nothing in it.
type CountedListOutput[T any] struct {
	Body countedListBody[T]
}

type countedListBody[T any] struct {
	Items []T `json:"items"`
	Total int `json:"total" doc:"The total, so a page says what it is a page of"`
}

// OverPeriod is a listing that covers a stretch of time and says which.
//
// Its own shape rather than two more fields on every listing: most lists here
// are about now, and a from and a to on those would be two empty strings a
// reader has to work out the meaning of.
type OverPeriod[T any] struct {
	Body struct {
		Items []T `json:"items"`
		Total int `json:"total,omitempty"`
		// The period these cover, said back, so a figure is never read apart
		// from the window it was worked out over.
		From string `json:"from,omitempty" doc:"The first day of the period. Absent where it runs from the beginning"`
		To   string `json:"to" doc:"The day it ends, which is not itself in it"`
	}
}

type listBody[T any] struct {
	Items []T `json:"items"`
	// Total is how many there are in all, where a listing is capped and the
	// caller would otherwise be unable to tell a clipped page from a complete
	// answer. Omitted by the listings that return everything.
	Total int `json:"total,omitempty"`
}

// VariantList renders variants for a response.
func VariantList(rows []catalog.Variant) *ListOutput[VariantBody] {
	out := &ListOutput[VariantBody]{}
	out.Body.Items = make([]VariantBody, 0, len(rows))
	for _, row := range rows {
		facing := row.CustomerFacing
		out.Body.Items = append(out.Body.Items, VariantBody{
			Name: row.Name, DisplayName: Spelled(row.Name, row.DisplayName),
			CustomerFacing: &facing, Retired: row.Retired(),
		})
	}
	return out
}

// Spelled is the display name where it says something the name does not.
//
// Absent where the two are the same string, so a reader is not handed the
// same word twice and a client has one thing to fall back to.
func Spelled(name, display string) string {
	if display == name {
		return ""
	}
	return display
}

// Refused turns a refusal from the data layer into one the caller sees as a
// refusal. Anything else is a fault here rather than a decision about them.
func Refused(logger *slog.Logger, err error, what string) error {
	if errors.Is(err, access.ErrDenied) {
		return huma.Error403Forbidden("not authorized")
	}
	return WentWrong(logger, what, err)
}

// ProductIn resolves a product by name inside db, with the catalog store over
// db. A name that resolves to nothing is refused as undeclared, and the
// refusal names the product.
func ProductIn(ctx context.Context, d Declaring, db bun.IDB,
	product string) (*catalog.Store, *catalog.Product, error) {

	store := d.Store(db)
	found, err := store.ProductByName(ctx, product)
	if err != nil {
		return nil, nil, Undeclared(d.Logger, err, "that product could not be looked up")
	}
	return store, found, nil
}

// BranchOrTagIn is ProductIn, then one of the product's releases by name. A fault
// on the second read is logged as the release's.
func BranchOrTagIn(ctx context.Context, d Declaring, db bun.IDB,
	product, branchOrTag string) (*catalog.Store, *catalog.Product, *catalog.BranchOrTag, error) {

	store, found, err := ProductIn(ctx, d, db, product)
	if err != nil {
		return nil, nil, nil, err
	}
	release, err := store.BranchOrTagByName(ctx, found.ID, branchOrTag)
	if err != nil {
		return nil, nil, nil, Undeclared(d.Logger, err, "that release could not be looked up")
	}
	return store, found, release, nil
}

// VariantIn is ProductIn, then one of the product's variants by name. A fault
// on the second read is logged as the variant's.
func VariantIn(ctx context.Context, d Declaring, db bun.IDB,
	product, variant string) (*catalog.Store, *catalog.Product, *catalog.Variant, error) {

	store, found, err := ProductIn(ctx, d, db, product)
	if err != nil {
		return nil, nil, nil, err
	}
	built, err := store.VariantByName(ctx, found.ID, variant)
	if err != nil {
		return nil, nil, nil, Undeclared(d.Logger, err, "that variant could not be looked up")
	}
	return store, found, built, nil
}

// Answer reports a declaration, distinguishing one that made something from
// one that found it already there.
func Answer[T any](created bool, item T) *DeclaredOutput[T] {
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	return &DeclaredOutput[T]{Status: status, Body: declared[T]{Created: created, Item: item}}
}

// DeclineDeclaration turns a refusal into the answer that describes it.
//
// A sentence the catalog wrote for the caller — a name that is empty, too long
// or malformed — is the answer. Anything else is a fault, logged and answered
// in words that name nothing about it.
func DeclineDeclaration(logger *slog.Logger, err error) error {
	switch {
	case errors.Is(err, database.ErrGoAgain):
		// A lost race, which the transaction around the act takes again.
		return err
	case !database.Publishable(err):
		return WentWrong(logger, "that could not be declared", err)
	case errors.Is(err, catalog.ErrDiffers):
		// Declared before, meaning something else. Answering with success
		// would let a pipeline quietly redefine what a name refers to.
		return huma.NewError(http.StatusConflict, err.Error())
	case errors.Is(err, catalog.ErrNotFound):
		// Composed from the names the caller supplied and fixed words, which
		// is what makes it safe to publish: an administrator declaring under
		// a product that does not exist needs to know which name was wrong.
		return Undeclared(nil, err, "")
	default:
		return huma.Error400BadRequest(err.Error())
	}
}

// LastScans is when a scan last arrived for each product, by product name.
//
// It reads the same answer the front page reads rather than asking a question
// of its own: two queries about when something was last scanned are two
// numbers that can disagree, and the one on the catalog would be the one
// nobody checks.
func LastScans(ctx context.Context, scans *ingest.Store, subject access.Subject) (map[string]string, error) {
	return lastScansBy(ctx, scans, subject, finding.Scope{},
		func(row ingest.LastUpload) string { return row.Product })
}

// LastScansIn is the same within one product, keyed by whichever level the
// caller is listing.
//
// Narrowed in the query rather than filtered afterwards, so a deployment with
// many products does not read every build to answer about one.
func LastScansIn(ctx context.Context, scans *ingest.Store, subject access.Subject, productID int64,
	key func(ingest.LastUpload) string) (map[string]string, error) {

	return lastScansBy(ctx, scans, subject, finding.Scope{ProductID: &productID}, key)
}

// lastScansBy is the newest arrival across the builds in scope, by key,
// whatever order the rows arrive in. Every stamp is UTC and the same width,
// so they compare as strings.
func lastScansBy(ctx context.Context, scans *ingest.Store, subject access.Subject, scope finding.Scope,
	key func(ingest.LastUpload) string) (map[string]string, error) {

	rows, err := scans.LastUploads(ctx, subject, scope, 0)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]string, len(rows))
	for _, row := range rows {
		if row.LastReceivedAt == nil {
			continue
		}
		if at := Stamp(*row.LastReceivedAt); at > seen[key(row)] {
			seen[key(row)] = at
		}
	}
	return seen, nil
}

// CalendarDate reads a calendar date, or nothing where one was cleared.
//
// A date rather than a moment: support ends on a day, and keeping a time of
// day would make "past" depend on the hour a deployment happened to be asked.
func CalendarDate(written string) (*time.Time, error) {
	if strings.TrimSpace(written) == "" {
		return nil, nil
	}
	on, err := time.Parse(time.DateOnly, strings.TrimSpace(written))
	if err != nil {
		return nil, huma.Error422UnprocessableEntity(
			fmt.Sprintf("%q is not a date — write it as YYYY-MM-DD, or leave it empty to clear",
				written))
	}
	return &on, nil
}

// OnDate reads a date that may be absent as the day it names.
func OnDate(on *time.Time) string {
	if on == nil {
		return ""
	}
	return on.UTC().Format(time.DateOnly)
}

// Named is the two names a product answers to, which are different strings
// wherever an operator declared a display name.
//
// Both, because a body carrying a role or a binding needs each for a different
// purpose: the address is what the withdraw beside the row resolves, and the
// display name is what the row says. Published as one pair rather than fetched
// twice, so the two cannot come back from different reads.
type Named struct {
	// Address is the form ProductByName matches: lowercased and trimmed.
	Address string
	// Display is the operator's own declaration, empty where it repeats the
	// address.
	Display string
}
