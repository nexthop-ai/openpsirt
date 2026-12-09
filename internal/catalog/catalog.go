// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Package catalog holds what a scan can be filed against: the products, the
// branches and tags within them, and the variants each of those is built as.
//
// Everything here is declared before it can be targeted. A scan naming
// something undeclared is rejected, because a mistyped branch or tag name would
// otherwise create one that looks entirely real — its own findings, its own
// counts, its own place in every report — while the real one appears to have
// stopped being scanned.
package catalog

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
	"github.com/nexthop-ai/openpsirt/internal/typedname"
)

// Kind distinguishes a moving line of development from a frozen point.
type Kind string

const (
	// Branch moves: it is rebuilt, and its current state changes.
	Branch Kind = "branch"
	// Tag never moves. It was built once and is what someone received.
	Tag Kind = "tag"
)

// Valid reports whether k is a kind we recognize.
func (k Kind) Valid() bool { return k == Branch || k == Tag }

// Kinds is every kind a release line can be.
func Kinds() []Kind { return []Kind{Branch, Tag} }

// ErrNotFound is returned when something named has not been declared.
var ErrNotFound = refusal.New("not declared")

// ErrExists is returned when a declaration would duplicate one already made.
var ErrExists = refusal.New("already declared")

// missingOr says which of the two a failed read was: a row that is not there,
// or a read that could not be made.
//
// One spelling, because the two answers differ by a status code at every
// caller. A reader that wraps every failure alike hands a caller "that
// does not exist" for a database it could not reach, and a caller that trusts
// it says so to whoever asked.
//
// absent names the thing, in the words a reader sees: "product 12", "build 4".
// reading names the act, for the line an operator gets: "look up product 12".
func missingOr(err error, absent, reading string) error {
	return database.FromRead(err, fmt.Errorf("%s: %w", absent, ErrNotFound), reading)
}

// Product is a thing that gets shipped.
type Product struct {
	bun.BaseModel `bun:"table:product,alias:p"`

	ID          int64      `bun:"id,pk,autoincrement"`
	Name        string     `bun:"name,notnull"`
	DisplayName string     `bun:"display_name,notnull"`
	EOLOn       *time.Time `bun:"eol_on"`
	// PairShare and PairApprovers are this product's own thresholds for
	// raising one pair agreeing to each other's work, where it states them.
	// Nil follows the deployment.
	PairShare     *int `bun:"pair_share"`
	PairApprovers *int `bun:"pair_approvers"`
	// OwnPackages is the package identifier prefixes naming this product's own
	// operating system packages, one to a line. Empty names none, and nil is
	// unset: nothing is judged through a package.
	OwnPackages *string   `bun:"own_packages"`
	CreatedAt   time.Time `bun:"created_at,notnull"`
	// RetiredAt is when this was taken out of use, or absent while it is in
	// use. Beside EOLOn rather than instead of it: a support date hides
	// nothing, and this takes the product out of every list and refuses new
	// scans while everything filed against it still resolves.
	RetiredAt *time.Time `bun:"retired_at"`
}

// Retired reports whether this product has been taken out of use.
func (p Product) Retired() bool { return p.RetiredAt != nil }

// BranchOrTag is a branch or a tag of a product.
//
// Both live here because they differ in one respect only — a branch moves and
// a tag does not — and share everything else.
type BranchOrTag struct {
	bun.BaseModel `bun:"table:branch_or_tag,alias:bt"`

	ID          int64  `bun:"id,pk,autoincrement"`
	ProductID   int64  `bun:"product_id,notnull"`
	Name        string `bun:"name,notnull"`
	DisplayName string `bun:"display_name,notnull"`
	Kind        Kind   `bun:"kind,notnull"`
	// ParentID is the branch a tag was cut from, where that is known. It is
	// what lets a branch be compared against its last release.
	ParentID *int64     `bun:"parent_id"`
	EOLOn    *time.Time `bun:"eol_on"`
	// ReleasedOn is when a tag actually went out, which is not when it was
	// declared here: a release recorded months after it shipped orders wrongly
	// against the others by its declaration, and the chart of what each
	// release shipped with labels its points with dates. Null where nobody has
	// said, and then the first scan of it stands in — something was built on
	// that day.
	ReleasedOn *time.Time `bun:"released_on"`
	CreatedAt  time.Time  `bun:"created_at,notnull"`
	// RetiredAt is when this was taken out of use, or absent while it is in
	// use. Beside EOLOn for the reason the product's is.
	RetiredAt *time.Time `bun:"retired_at"`
}

// Retired reports whether this release has been taken out of use.
func (s BranchOrTag) Retired() bool { return s.RetiredAt != nil }

// Variant is one of the ways a branch or tag is built — a chip variant, an operating
// system, an architecture.
//
// It belongs to the product rather than to any one release, so one introduced in a
// later release does not appear to have existed in earlier ones.
type Variant struct {
	bun.BaseModel `bun:"table:variant,alias:v"`

	ID          int64  `bun:"id,pk,autoincrement"`
	ProductID   int64  `bun:"product_id,notnull"`
	Name        string `bun:"name,notnull"`
	DisplayName string `bun:"display_name,notnull"`
	// CustomerFacing says whether this ships to customers or exists only
	// internally. It feeds ranking: a critical in a test-only artifact matters
	// less than a medium in something a customer runs.
	CustomerFacing bool      `bun:"customer_facing,notnull"`
	CreatedAt      time.Time `bun:"created_at,notnull"`
	// RetiredAt is when this was taken out of use, or absent while it is in
	// use. A retired variant is offered nowhere and accepts no scan, and
	// everything already filed against it still resolves by name.
	RetiredAt *time.Time `bun:"retired_at"`
}

// Retired reports whether this variant has been taken out of use.
func (v Variant) Retired() bool { return v.RetiredAt != nil }

// Store reads and writes the catalog.
type Store struct{ db bun.IDB }

// NewStore returns a store over db.
func NewStore(db bun.IDB) *Store { return &Store{db: db} }

// maxNameLength matches the column width in characters, which is bounded so a
// unique index on it stays inside every engine's key-length limit.
const maxNameLength = database.NameWidth

// validName rejects what would be confusing or unusable as an identifier.
func validName(what, name string) error {
	trimmed := strings.TrimSpace(name)
	switch {
	case trimmed == "":
		return refusal.Errorf("%s name is empty", what)
	case trimmed != name:
		return refusal.Errorf("%s name %q has leading or trailing spaces", what, name)
	case utf8.RuneCountInString(name) > maxNameLength:
		return refusal.Errorf("%s name is %d characters; the limit is %d",
			what, utf8.RuneCountInString(name), maxNameLength)
	}
	// A name travels into places that are not this database: a path, a header,
	// the filename on an export somebody downloads. A control character or a
	// quote is unusable in all three — a quote ends a quoted header field
	// early and a carriage return ends the header — and none of them is
	// anything somebody meant to type. The export writes its own safe filename
	// as well, because a name declared before this check is still in here.
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' {
			return refusal.Errorf("%s name %q contains a character that cannot travel "+
				"in a path or a header", what, name)
		}
	}
	return nil
}

// validAddressedName is validName for a name that is also a path segment in
// every address about the thing it names. A display name is checked by
// validName alone.
func validAddressedName(what, name string) error {
	if err := validName(what, name); err != nil {
		return err
	}
	return typedname.Addressable(what+" name", name)
}

// DeclareProduct records a product so scans may be filed against it.
func (s *Store) DeclareProduct(ctx context.Context, name, displayName string) (*Product, error) {
	if err := validAddressedName("product", name); err != nil {
		return nil, err
	}
	// Trimmed and checked the way the name is, which the two siblings get by
	// deriving it from the name: a display name is what a screen puts in
	// front of somebody and what a report is titled with.
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = name
	}
	if err := validName("product display", displayName); err != nil {
		return nil, err
	}
	if _, err := s.ProductByName(ctx, name); err == nil {
		return nil, fmt.Errorf("product %q: %w", name, ErrExists)
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	p := &Product{Name: typedname.Matching(name), DisplayName: displayName, CreatedAt: now()}
	if _, err := s.db.NewInsert().Model(p).Exec(ctx); err != nil {
		return nil, fmt.Errorf("declare product %q: %w", name, err)
	}
	return p, nil
}

// EndOfLife is when support for something ends, and where that date was
// stated.
//
// A date rather than a flag: a date answers "what goes out of support next
// quarter", which is a real planning question, and it takes effect on its own
// rather than waiting for somebody to remember. It is how lifecycle policies
// are actually published.
type EndOfLife struct {
	// On is the date, or absent where nothing has said one.
	On *time.Time
	// FromBranchOrTag says the release stated this rather than inheriting the
	// product's. Carried so a screen can say whose decision it is looking at.
	FromBranchOrTag bool
}

// Past reports whether the date has passed, as of when.
//
// Absent is not past. A release nobody has dated is supported until somebody
// says otherwise, which is the only reading that does not switch things off by
// default.
func (e EndOfLife) Past(at time.Time) bool {
	return e.On != nil && !at.Before(*e.On)
}

// SetProductEndOfLife records when a product goes out of support, or clears
// it.
//
// Reversible, because extended support happens and the alternative is
// recreating a product to undo a date.
func (s *Store) SetProductEndOfLife(ctx context.Context, productID int64, on *time.Time) error {
	return s.setEndOfLife(ctx, (*Product)(nil), productID, on, "product")
}

// SetBranchOrTagEndOfLife records when one release goes out of support, or clears
// it so the release follows its product again.
//
// Cleared rather than set to the product's date, for the reason a product's
// minimum severity is cleared rather than copied: a release holding the product's
// current date would stop following it the next time the product moved, and
// nobody would see that happen.
func (s *Store) SetBranchOrTagEndOfLife(ctx context.Context, branchOrTagID int64, on *time.Time) error {
	return s.setEndOfLife(ctx, (*BranchOrTag)(nil), branchOrTagID, on, "release")
}

// SetReleasedOn records when a release actually went out, or clears it.
//
// Settable after the fact, because that is when it is usually known. A tag
// is declared here so scans can be filed against it, which happens whenever
// somebody gets to it — before the release, months after, or as part of
// backfilling a year. Ordering releases by when they were declared here makes
// a chart of what each shipped with read as an accident of administration.
//
// A date rather than a moment: a release goes out on a day, and the hour a
// deployment happens to be asked is not part of the answer.
func (s *Store) SetReleasedOn(ctx context.Context, branchOrTagID int64, on *time.Time) error {
	q := s.db.NewUpdate().Model((*BranchOrTag)(nil)).Where(`"id" = ?`, branchOrTagID)
	if on == nil {
		q = q.Set(`"released_on" = NULL`)
	} else {
		q = q.Set(`"released_on" = ?`, on.UTC().Truncate(24*time.Hour))
	}
	res, err := q.Exec(ctx)
	if err != nil {
		return fmt.Errorf("record when this release went out: %w", err)
	}
	return counted(res, "release", branchOrTagID, "record when this release went out")
}

// FillInParent records which branch a tag was cut from, where nothing has been
// said yet.
//
// Filling in, never changing. A pipeline that does not know
// declares the tag without a parent, and release readiness then reports that
// nothing has ever been released from the branch — which is indistinguishable
// from a branch that has genuinely shipped nothing. Saying it late is the same
// act arriving late, because nothing had been said for it to contradict.
//
// Naming a *different* branch is refused, and so is clearing one: a tag is one
// frozen point and it came from wherever it came from. Somebody who recorded
// the wrong one has recorded a fact wrongly, and that is a correction to make
// deliberately rather than by typing over it.
//
// A parent is a branch and nothing is its own parent. Both are refused rather
// than stored: a cycle here is a comparison that never returns, and a tag
// under a tag is a line that does not exist.
//
// It reports whether it filled one in, so the act can be recorded where it
// happened and nowhere else.
func (s *Store) FillInParent(ctx context.Context, branchOrTagID, parent int64) (bool, error) {
	var child BranchOrTag
	if err := s.db.NewSelect().Model(&child).Column("kind", "product_id").
		Where(`"id" = ?`, branchOrTagID).Scan(ctx); err != nil {
		return false, missingOr(err, fmt.Sprintf("release %d", branchOrTagID),
			fmt.Sprintf("look up what release %d is", branchOrTagID))
	}
	if err := s.validParent(ctx, child.Kind, branchOrTagID, child.ProductID, parent); err != nil {
		return false, err
	}
	// Only where nothing stands, asked in the write rather than before it: a
	// check and a write that are two statements are two moments, and what is
	// being protected here is that a stated parent never changes.
	res, err := s.db.NewUpdate().Model((*BranchOrTag)(nil)).
		Set(`"parent_id" = ?`, parent).
		Where(`"id" = ?`, branchOrTagID).
		Where(`"parent_id" IS NULL`).
		Exec(ctx)
	if err != nil {
		return false, fmt.Errorf("record what this release was cut from: %w", err)
	}
	n, err := database.Affected(res)
	if err != nil {
		return false, fmt.Errorf("record what this release was cut from: %w", err)
	}
	if n == 0 {
		var stood *int64
		if err := s.db.NewSelect().Model((*BranchOrTag)(nil)).Column("parent_id").
			Where(`"id" = ?`, branchOrTagID).Scan(ctx, &stood); err != nil {
			return false, missingOr(err, fmt.Sprintf("release %d", branchOrTagID),
				fmt.Sprintf("read what release %d was cut from", branchOrTagID))
		}
		if stood != nil && *stood == parent {
			return false, nil
		}
		return false, fmt.Errorf("%w: this release already says what it was cut from, and a "+
			"release came from wherever it came from", ErrDiffers)
	}
	return true, nil
}

// validParent refuses a parent a release cannot have: one for anything but a
// tag, the release itself, anything but a branch, or a branch of another
// product. childID is zero for a release not yet recorded.
//
// One check for declaring and for filling in, so a parent the second refuses
// is never recorded by the first.
func (s *Store) validParent(ctx context.Context, childKind Kind, childID, productID, parent int64) error {
	if childKind != Tag {
		return refusal.Errorf("only a tag is cut from a branch, and this is a %s", childKind)
	}
	if parent == childID {
		return refusal.Errorf("a release cannot be cut from itself")
	}
	var from BranchOrTag
	if err := s.db.NewSelect().Model(&from).Column("kind", "product_id").
		Where(`"id" = ?`, parent).Scan(ctx); err != nil {
		return missingOr(err, fmt.Sprintf("release %d", parent),
			fmt.Sprintf("look up what release %d is", parent))
	}
	if from.Kind != Branch {
		return refusal.Errorf("a release is cut from a branch, and that is a %s", from.Kind)
	}
	if from.ProductID != productID {
		return refusal.Errorf("a release is cut from a branch of its own product")
	}
	return nil
}

func (s *Store) setEndOfLife(ctx context.Context, model any, id int64, on *time.Time, what string) error {
	q := s.db.NewUpdate().Model(model).Where(`"id" = ?`, id)
	if on == nil {
		q = q.Set(`"eol_on" = NULL`)
	} else {
		// Stored as a date rather than a moment. Support ends on a day, and
		// keeping a time of day would make "past" depend on the hour a
		// deployment happened to be asked.
		q = q.Set(`"eol_on" = ?`, on.UTC().Truncate(24*time.Hour))
	}
	res, err := q.Exec(ctx)
	if err != nil {
		return fmt.Errorf("record when this %s goes out of support: %w", what, err)
	}
	return counted(res, what, id, "record when this "+what+" goes out of support")
}

// EndOfLifeForBuild reads the date in force for the release one build belongs
// to.
//
// The release's own where it has stated one, the product's otherwise. A
// release with no date of its own inherits rather than copying, so it keeps
// following the product when the product's policy moves.
//
// A build is of a release, and support ends for the release rather than for
// one of the ways it is built: shipping two chip variants of a version does
// not make one of them supported for longer than the other.
func (s *Store) EndOfLifeForBuild(ctx context.Context, buildID int64) (EndOfLife, error) {
	return s.endOfLife(ctx,
		`"bt"."id" IN (SELECT "b"."branch_or_tag_id" FROM "build" AS "b" WHERE "b"."id" = ?)`, buildID,
		"build", buildID)
}

func (s *Store) endOfLife(ctx context.Context, where string, arg any, what string, id int64) (EndOfLife, error) {
	var stated struct {
		BranchOrTag *time.Time `bun:"branch_or_tag_eol"`
		Product     *time.Time `bun:"product_eol"`
	}
	err := s.db.NewSelect().
		TableExpr(`"branch_or_tag" AS "bt"`).
		Join(`JOIN "product" AS "p" ON "p"."id" = "bt"."product_id"`).
		ColumnExpr(`"bt"."eol_on" AS "branch_or_tag_eol"`).
		ColumnExpr(`"p"."eol_on" AS "product_eol"`).
		Where(where, arg).
		Scan(ctx, &stated)
	if err != nil {
		return EndOfLife{}, missingOr(err, fmt.Sprintf("%s %d", what, id),
			fmt.Sprintf("read when this %s goes out of support", what))
	}
	if stated.BranchOrTag != nil {
		return EndOfLife{On: stated.BranchOrTag, FromBranchOrTag: true}, nil
	}
	return EndOfLife{On: stated.Product}, nil
}

// BuildMoves reports whether a build's release can change.
//
// A branch moves: it is rebuilt, and its current state changes. A tag never
// does — it was built once and is what somebody received. Everything that turns
// on "can this still be fixed" asks here rather than reading the kind for
// itself, so the two cannot come to disagree.
func (s *Store) BuildMoves(ctx context.Context, buildID int64) (bool, error) {
	var kind string
	err := s.db.NewSelect().
		TableExpr(`"branch_or_tag" AS "bt"`).
		ColumnExpr(`"bt"."kind"`).
		Where(`"bt"."id" IN (SELECT "b"."branch_or_tag_id" FROM "build" AS "b" WHERE "b"."id" = ?)`, buildID).
		Scan(ctx, &kind)
	if err != nil {
		return false, missingOr(err, fmt.Sprintf("build %d", buildID), "read whether that release moves")
	}
	return Kind(kind) == Branch, nil
}

// TagBranchesAndTags is which releases were built once and cannot change.
//
// The counterpart of BranchesAndTagsPastEndOfLife, and used the same way: a sweep takes
// the deadline off everything on one of them, because a deadline on a release
// nothing will ever land in was unmeetable the moment it was written.
func (s *Store) TagBranchesAndTags(ctx context.Context) ([]int64, error) {
	var ids []int64
	if err := s.db.NewSelect().
		TableExpr(`"branch_or_tag" AS "bt"`).
		ColumnExpr(`"bt"."id"`).
		Where(`"bt"."kind" = ?`, Tag).Scan(ctx, &ids); err != nil {
		return nil, fmt.Errorf("read which releases were built once: %w", err)
	}
	return ids, nil
}

// BranchesAndTagsPastEndOfLife is which releases have gone out of support by a date.
//
// The date comparison is spelled here and nowhere else. What "past end of
// life" means decides three separate things — whether a finding carries a
// deadline, whether a build going quiet is a fault, and what a screen says —
// and this project's bugs have all come from letting one fact into two rules.
func (s *Store) BranchesAndTagsPastEndOfLife(ctx context.Context, at time.Time) ([]int64, error) {
	return s.branchesAndTagsEndingBy(ctx, at)
}

// BranchesAndTagsEndingBy is which releases will have gone out of support by a date.
//
// The same question asked of a day that has not arrived. Nothing warns
// before a release crosses: the day it does, the deadline comes off every
// open finding on it, and a pile of work leaves every overdue count at once
// with nobody having decided anything. Asking ahead is what makes that a date
// somebody can plan for rather than a figure that moves overnight.
func (s *Store) BranchesAndTagsEndingBy(ctx context.Context, by time.Time) ([]int64, error) {
	return s.branchesAndTagsEndingBy(ctx, by)
}

// branchesAndTagsEndingBy is the predicate both of those ask, spelled once: a release
// answering to its own date where it states one and to its product's
// otherwise.
func (s *Store) branchesAndTagsEndingBy(ctx context.Context, at time.Time) ([]int64, error) {
	past, args := PastEndOfLife("bt", "p", at)
	var ids []int64
	err := s.db.NewSelect().
		TableExpr(`"branch_or_tag" AS "bt"`).
		Join(`JOIN "product" AS "p" ON "p"."id" = "bt"."product_id"`).
		ColumnExpr(`"bt"."id"`).
		Where(past, args...).
		OrderExpr(`"bt"."id"`).
		Scan(ctx, &ids)
	if err != nil {
		return nil, fmt.Errorf("read which releases are out of support: %w", err)
	}
	return ids, nil
}

// PastEndOfLife is the condition, as SQL, under which a release has gone out
// of support by a date, over a branch or tag and its product under the aliases given.
//
// The release's own date where it has one, the product's otherwise — the same
// precedence a single read applies, written as a condition rather than fetched
// and compared, so a deployment with thousands of releases is one statement.
func PastEndOfLife(branchOrTag, product string, at time.Time) (string, []any) {
	day := at.UTC().Truncate(24 * time.Hour)
	s, p := `"`+branchOrTag+`"."eol_on"`, `"`+product+`"."eol_on"`
	return `((` + s + ` IS NOT NULL AND ` + s + ` <= ?)
			OR (` + s + ` IS NULL AND ` + p + ` IS NOT NULL AND ` + p + ` <= ?))`, []any{day, day}
}

// OnTheClock is the condition, as SQL, under which a release carries
// deadlines at a moment: it moves, and it has not gone out of support. The
// branch or tag and its product are joined by the caller under the aliases given.
//
// The condition a scan applies to the build it writes, as one expression, so
// that a recount reaching findings across many releases leaves the same ones
// off the clock that the scan did.
func OnTheClock(branchOrTag, product string, at time.Time) (string, []any) {
	past, args := PastEndOfLife(branchOrTag, product, at)
	return `("` + branchOrTag + `"."kind" = ? AND NOT ` + past + `)`, append([]any{string(Branch)}, args...)
}

// Retired is a release that has gone out of support, with what it belongs to
// and which date put it there.
type Retired struct {
	BranchOrTagID int64
	ProductID     int64
	Product       string
	BranchOrTag   string
	// ProductShown and BranchOrTagShown are what a screen calls each.
	ProductShown     string
	BranchOrTagShown string
	Kind             Kind
	// EndedOn is the date support ended: the release's own where it stated
	// one, its product's otherwise.
	EndedOn time.Time
	// Inherited says the date came from the product rather than from this
	// release. Following a date and stating the same one are different
	// things, and only one of them survives the product changing its mind.
	Inherited bool
}

// OutOfSupport lists the releases somebody may see that have gone out of
// support.
//
// The releases themselves are asked of BranchesAndTagsEndingBy rather than spelled
// again. The date comparison lives in exactly one place. A report that works
// it out for itself eventually describes a different set of releases from the
// one whose deadlines were stripped, and it is the report people believe.
//
// A release whose date has not arrived is included where `by` is later than
// `at`, so one call answers both what has ended and what is about to. Which of
// the two a row is, is the caller's to read off the date it carries.
//
// A retired release, or a release of a retired product, is left out: retiring
// takes a row out of every list. BranchesAndTagsEndingBy keeps them, because
// the deadline sweep sharing it still strips their deadlines.
func (s *Store) OutOfSupport(ctx context.Context, subject access.Subject,
	at, by time.Time) ([]Retired, error) {

	// A person's question. A pipeline key reads back what was filed on the
	// builds it may send to, and which releases a deployment has stopped
	// supporting is not that.
	// Not merely empty: "here is nothing" and "you cannot ask" are
	// different statements, and this is the second. A person holding
	// nothing is the first, and is answered below.
	if subject.Kind != access.Person {
		return nil, access.Denied("read which releases are out of support")
	}
	products, all := subject.Products()
	if !all && len(products) == 0 {
		return nil, nil
	}
	if by.Before(at) {
		by = at
	}
	past, err := s.BranchesAndTagsEndingBy(ctx, by)
	if err != nil {
		return nil, err
	}
	if len(past) == 0 {
		return nil, nil
	}

	out := make([]Retired, 0, len(past))
	err = database.IDsInBatches(ctx, past, func(ctx context.Context, batch []int64) error {
		var rows []struct {
			BranchOrTagID int64      `bun:"branch_or_tag_id"`
			ProductID     int64      `bun:"product_id"`
			Product       string     `bun:"product"`
			BranchOrTag   string     `bun:"branch_or_tag"`
			ProductShown  string     `bun:"product_name"`
			ReleaseShown  string     `bun:"branch_or_tag_name"`
			Kind          Kind       `bun:"kind"`
			OwnEOL        *time.Time `bun:"own_eol"`
			ProductEOL    *time.Time `bun:"product_eol"`
		}
		q := s.db.NewSelect().
			TableExpr(`"branch_or_tag" AS "bt"`).
			Join(`JOIN "product" AS "p" ON "p"."id" = "bt"."product_id"`).
			ColumnExpr(`"bt"."id" AS "branch_or_tag_id"`).
			ColumnExpr(`"bt"."name" AS "branch_or_tag"`).
			ColumnExpr(`"bt"."kind" AS "kind"`).
			ColumnExpr(`"bt"."eol_on" AS "own_eol"`).
			ColumnExpr(`"p"."id" AS "product_id"`).
			ColumnExpr(`"p"."name" AS "product"`).
			ColumnExpr(`"p"."eol_on" AS "product_eol"`).
			ColumnExpr(ShownExpr("p")+` AS "product_name"`).
			ColumnExpr(ShownExpr("bt")+` AS "branch_or_tag_name"`).
			Where(`"bt"."id" IN (?)`, bun.List(batch)).
			Where(`"bt"."retired_at" IS NULL`).
			Where(`"p"."retired_at" IS NULL`).
			OrderExpr(`"p"."name", "bt"."name"`)
		if !all {
			q = q.Where(`"bt"."product_id" IN (?)`, bun.List(products))
		}
		if err := q.Scan(ctx, &rows); err != nil {
			return fmt.Errorf("read the releases that are out of support: %w", err)
		}
		for _, row := range rows {
			ended := Retired{
				BranchOrTagID: row.BranchOrTagID, ProductID: row.ProductID,
				Product: row.Product, BranchOrTag: row.BranchOrTag, Kind: row.Kind,
				ProductShown: row.ProductShown, BranchOrTagShown: row.ReleaseShown,
			}
			switch {
			case row.OwnEOL != nil:
				ended.EndedOn = row.OwnEOL.UTC()
			case row.ProductEOL != nil:
				ended.EndedOn, ended.Inherited = row.ProductEOL.UTC(), true
			default:
				// The set came from the comparison above, so one of the two
				// dates is always there. Skipping rather than reporting a
				// zero date keeps a row that cannot happen from reading as a
				// release that ended in year one.
				continue
			}
			out = append(out, ended)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetPairThresholds records this product's own thresholds for raising one pair
// agreeing to each other's work. Nil clears one, so the product follows the
// deployment again, for the reason clearing the minimum severity does.
func (s *Store) SetPairThresholds(ctx context.Context, productID int64,
	share, approvers *int) error {

	res, err := s.db.NewUpdate().Model((*Product)(nil)).
		Set(`"pair_share" = ?`, share).
		Set(`"pair_approvers" = ?`, approvers).
		Where(`"id" = ?`, productID).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("record this product's thresholds for one pair: %w", err)
	}
	return counted(res, "product", productID, "record this product's thresholds for one pair")
}

// SetOwnPackages records the package identifier prefixes naming this
// product's own operating system packages. None names none, so every
// operating system package it ships is built elsewhere.
func (s *Store) SetOwnPackages(ctx context.Context, productID int64, prefixes []string) error {
	joined := strings.Join(prefixes, "\n")
	return s.ownPackages(ctx, productID, &joined)
}

// UnsetOwnPackages leaves a product's own packages unset, so nothing it ships
// is judged through an operating system package.
func (s *Store) UnsetOwnPackages(ctx context.Context, productID int64) error {
	return s.ownPackages(ctx, productID, nil)
}

// ownPackages writes a product's own packages as stored: nil is unset.
func (s *Store) ownPackages(ctx context.Context, productID int64, stated *string) error {
	res, err := s.db.NewUpdate().Model((*Product)(nil)).
		Set(`"own_packages" = ?`, stated).
		Where(`"id" = ?`, productID).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("record this product's own packages: %w", err)
	}
	return counted(res, "product", productID, "record this product's own packages")
}

// OwnPrefixes is the prefixes a product names as its own packages, as
// stored, and whether it states any answer: unset is nil and false, and none
// is empty and true.
func (p Product) OwnPrefixes() ([]string, bool) {
	switch {
	case p.OwnPackages == nil:
		return nil, false
	case *p.OwnPackages == "":
		return []string{}, true
	}
	return strings.Split(*p.OwnPackages, "\n"), true
}

// SetPublishes records whether a product's security documents are served to
// anybody, and answers whether that moved anything.
func (s *Store) SetPublishes(ctx context.Context, productID int64, publishes bool) error {
	res, err := s.db.NewUpdate().Model((*Product)(nil)).
		Set(`"publishes" = ?`, publishes).
		Where(`"id" = ?`, productID).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("record whether this product publishes: %w", err)
	}
	return counted(res, "product", productID, "record whether this product publishes")
}

// Publishing is every product in use whose security documents are served to
// anybody, by identifier.
//
// It takes no subject. It is what builds the subject the published documents
// are read as, and the answer is the deployment's configuration, the same for
// everybody who asks.
func (s *Store) Publishing(ctx context.Context) ([]int64, error) {
	return s.publishing(ctx, true)
}

// Publishes is every product whose documents an administrator chose to
// publish, in use or not, as a set. What a catalog listing reads.
func (s *Store) Publishes(ctx context.Context) (map[int64]bool, error) {
	ids, err := s.publishing(ctx, false)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// publishing is the products whose documents are published, in use only or
// every one.
//
// Read by its column rather than through the product's model. Whether a
// product publishes is asked by the published surface, the pass that writes
// its documents, the catalog listing and the refusal of a name folding like a
// publishing product's, and nowhere a product is otherwise read or declared.
func (s *Store) publishing(ctx context.Context, inUse bool) ([]int64, error) {
	q := s.db.NewSelect().TableExpr(`"product" AS "p"`).
		ColumnExpr(`"p"."id"`).
		Where(`"p"."publishes" = ?`, true).
		OrderExpr(`"p"."id"`)
	if inUse {
		q = q.Where(`"p"."retired_at" IS NULL`)
	}
	var ids []int64
	if err := q.Scan(ctx, &ids); err != nil {
		return nil, fmt.Errorf("read which products publish: %w", err)
	}
	return ids, nil
}

// MinimumSeverities is the minimum severity each product states of its own, by
// identifier. A product following the deployment is absent.
//
// Read by its column rather than through the product's model, as whether a
// product publishes is: the catalog listing, a product's overview and the act
// setting it ask, and nowhere a product is otherwise read or declared.
func (s *Store) MinimumSeverities(ctx context.Context) (map[int64]string, error) {
	var rows []struct {
		ID   int64  `bun:"id"`
		Word string `bun:"minimum_severity"`
	}
	if err := s.db.NewSelect().TableExpr(`"product" AS "p"`).
		ColumnExpr(`"p"."id"`).ColumnExpr(`"p"."minimum_severity"`).
		Where(`"p"."minimum_severity" IS NOT NULL`).
		Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("read what each product triages: %w", err)
	}
	out := make(map[int64]string, len(rows))
	for _, row := range rows {
		out[row.ID] = row.Word
	}
	return out, nil
}

// MinimumSeverityOf is the minimum severity one product states of its own, or
// nil where it follows the deployment.
func (s *Store) MinimumSeverityOf(ctx context.Context, productID int64) (*string, error) {
	var stated struct {
		Word *string `bun:"minimum_severity"`
	}
	err := s.db.NewSelect().TableExpr(`"product" AS "p"`).
		ColumnExpr(`"p"."minimum_severity"`).
		Where(`"p"."id" = ?`, productID).
		Scan(ctx, &stated)
	if err != nil {
		return nil, missingOr(err, fmt.Sprintf("product %d", productID),
			fmt.Sprintf("read what product %d triages", productID))
	}
	return stated.Word, nil
}

// SetMinimumSeverity records what a product considers worth triaging, or clears
// it so the product follows the deployment again.
//
// Cleared rather than set to the deployment's current value. A product that
// copied it the day somebody looked at it would stop following the
// deployment the next time the deployment changed its mind, and nobody would
// see that happen.
func (s *Store) SetMinimumSeverity(ctx context.Context, productID int64, word string) error {
	q := s.db.NewUpdate().Model((*Product)(nil)).Where(`"id" = ?`, productID)
	if word == "" {
		q = q.Set(`"minimum_severity" = NULL`)
	} else {
		q = q.Set(`"minimum_severity" = ?`, word)
	}
	res, err := q.Exec(ctx)
	if err != nil {
		return fmt.Errorf("record what this product triages: %w", err)
	}
	return counted(res, "product", productID, "record what this product triages")
}

// ProductByName finds a product, or reports that it was never declared.
func (s *Store) ProductByName(ctx context.Context, name string) (*Product, error) {
	p := new(Product)
	err := s.db.NewSelect().Model(p).Where(`"name" = ?`, typedname.Matching(name)).Scan(ctx)
	if err != nil {
		if database.IsNoRows(err) {
			return nil, fmt.Errorf("product %q: %w", name, ErrNotFound)
		}
		return nil, fmt.Errorf("look up product %q: %w", name, err)
	}
	return p, nil
}

// DeclareBranchOrTag records a branch or tag of a product.
func (s *Store) DeclareBranchOrTag(ctx context.Context, productID int64, name string, kind Kind, parentID *int64) (*BranchOrTag, error) {
	if err := validAddressedName("branch_or_tag", name); err != nil {
		return nil, err
	}
	if !kind.Valid() {
		return nil, refusal.Errorf("branch or tag kind %q: want %q or %q", kind, Branch, Tag)
	}
	if _, err := s.BranchOrTagByName(ctx, productID, name); err == nil {
		return nil, fmt.Errorf("branch or tag %q: %w", name, ErrExists)
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if parentID != nil {
		if err := s.validParent(ctx, kind, 0, productID, *parentID); err != nil {
			return nil, err
		}
	}

	st := &BranchOrTag{
		ProductID: productID, Name: typedname.Matching(name), DisplayName: strings.TrimSpace(name),
		Kind: kind, ParentID: parentID, CreatedAt: now(),
	}
	if _, err := s.db.NewInsert().Model(st).Exec(ctx); err != nil {
		return nil, fmt.Errorf("declare branch or tag %q: %w", name, err)
	}
	return st, nil
}

// BranchOrTagByName finds a branch or tag within a product.
func (s *Store) BranchOrTagByName(ctx context.Context, productID int64, name string) (*BranchOrTag, error) {
	return rowByName[BranchOrTag](ctx, s.db, productID, name, "branch or tag")
}

// rowByName reads the row of one model a product holds under a name, matched
// as every name is. what names the kind in the error.
func rowByName[T any](ctx context.Context, db bun.IDB, productID int64, name, what string) (*T, error) {
	row := new(T)
	err := db.NewSelect().Model(row).
		Where(`"product_id" = ?`, productID).Where(`"name" = ?`, typedname.Matching(name)).Scan(ctx)
	if err != nil {
		if database.IsNoRows(err) {
			return nil, fmt.Errorf("%s %q: %w", what, name, ErrNotFound)
		}
		return nil, fmt.Errorf("look up %s %q: %w", what, name, err)
	}
	return row, nil
}

// DeclareVariant records a way a product is built.
//
// Once per product, not once per release. A variant is a chip, an
// architecture, an operating system — a property of the product that does not
// change because a new release came out. Restating it per release is how one
// release ends up with a name spelled differently from the last, and three
// spellings are three sets of findings with nothing saying they belong
// together.
func (s *Store) DeclareVariant(ctx context.Context, productID int64, name string, customerFacing bool) (*Variant, error) {
	if err := validAddressedName("variant", name); err != nil {
		return nil, err
	}
	if _, err := s.VariantByName(ctx, productID, name); err == nil {
		return nil, fmt.Errorf("variant %q: %w", name, ErrExists)
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	v := &Variant{
		ProductID: productID, Name: typedname.Matching(name), DisplayName: strings.TrimSpace(name),
		CustomerFacing: customerFacing, CreatedAt: now(),
	}
	if _, err := s.db.NewInsert().Model(v).Exec(ctx); err != nil {
		return nil, fmt.Errorf("declare variant %q: %w", name, err)
	}
	return v, nil
}

// VariantByName finds one of a product's variants.
func (s *Store) VariantByName(ctx context.Context, productID int64, name string) (*Variant, error) {
	return rowByName[Variant](ctx, s.db, productID, name, "variant")
}

// Resolve turns the names a scan supplies into the build it is filed against.
//
// Every part must already be declared. The error names exactly which part is
// missing, because whoever sees the failed upload needs to know what to add
// rather than that something, somewhere, was wrong.
//
// The pair itself is not declared. Once the product, the release and the
// variant all exist, a scan saying this release was built as that variant is
// reporting a fact rather than naming something new, so the row is recorded on
// first use. It is also why a variant introduced later stays out of earlier
// releases: nothing ever filed a scan for it there.
func (s *Store) Resolve(ctx context.Context, product, branchOrTag, variant string) (*Build, error) {
	named, err := s.Locate(ctx, product, branchOrTag, variant)
	if err != nil {
		return nil, err
	}
	return s.BuildFor(ctx, named.BranchOrTagID, named.VariantID)
}

// Named is what an upload said it was for, resolved to rows but not yet
// recorded as a build.
//
// The three names are the stored ones rather than the ones that were typed. A
// name people type is matched without regard to capitals, so two callers
// naming one build spell it two ways, and anything a document is identified by
// has to be the same string both times.
type Named struct {
	ProductID     int64
	BranchOrTagID int64
	VariantID     int64
	Product       string
	BranchOrTag   string
	Variant       string
	// ProductRetired, BranchOrTagRetired and VariantRetired say which part of the
	// build named here is out of use. Carried rather than refused inside the
	// lookup, because resolving the names is how a document already issued
	// for it is still found and how its findings are still read. Filing a
	// scan is the one act that refuses.
	ProductRetired     bool
	BranchOrTagRetired bool
	VariantRetired     bool
}

// LocateVisible is Locate for one sender, reporting anything they may not file
// against as not declared.
//
// The same answer as a name nobody ever declared, deliberately. A key holds one
// product; without this, presenting it and guessing at names elsewhere would
// return a different error for a name that exists — which turns a stolen build
// credential into a reader of the whole shipping catalog.
func (s *Store) LocateVisible(ctx context.Context, subject access.Subject, product, branchOrTag, variant string) (*Named, error) {
	p, err := s.ProductByName(ctx, product)
	if err != nil {
		return nil, err
	}
	// Somebody brought into a case here may resolve the build's names, and
	// nothing more: what they were told about names a product, so refusing
	// to resolve it would refuse them the one thing they were granted
	// while telling them nothing they did not already know. Every read
	// past this still asks about the issue.
	if !subject.Reaches(p.ID) {
		return nil, fmt.Errorf("product %q: %w", product, ErrNotFound)
	}
	return s.Locate(ctx, product, branchOrTag, variant)
}

// LocateForCodeFinding is LocateVisible for a read of one code finding, which somebody
// granted a code finding recorded as a flaw in the product may also make. Every read past it
// asks about the code finding.
func (s *Store) LocateForCodeFinding(ctx context.Context, subject access.Subject, product, branchOrTag, variant string) (*Named, error) {
	p, err := s.ProductByName(ctx, product)
	if err != nil {
		return nil, err
	}
	if !subject.ReachesCodeFinding(p.ID) {
		return nil, fmt.Errorf("product %q: %w", product, ErrNotFound)
	}
	return s.Locate(ctx, product, branchOrTag, variant)
}

// Locate turns the names an upload states into the things they refer to,
// without recording anything.
//
// Separate from Resolve so that whether the sender is allowed to file against
// this can be decided before the pair is written down. Recording first and
// checking afterwards leaves a row created by a request that was refused.
func (s *Store) Locate(ctx context.Context, product, branchOrTag, variant string) (*Named, error) {
	p, err := s.ProductByName(ctx, product)
	if err != nil {
		return nil, err
	}
	st, err := s.BranchOrTagByName(ctx, p.ID, branchOrTag)
	if err != nil {
		return nil, fmt.Errorf("product %q: %w", product, err)
	}
	v, err := s.VariantByName(ctx, p.ID, variant)
	if err != nil {
		return nil, fmt.Errorf("product %q: %w", product, err)
	}
	return &Named{
		ProductID: p.ID, BranchOrTagID: st.ID, VariantID: v.ID,
		Product: p.Name, BranchOrTag: st.Name, Variant: v.Name,
		ProductRetired: p.Retired(), BranchOrTagRetired: st.Retired(), VariantRetired: v.Retired(),
	}, nil
}

// BuildFor returns the row for a release built as a variant, recording it the
// first time.
func (s *Store) BuildFor(ctx context.Context, branchOrTagID, variantID int64) (*Build, error) {
	build := new(Build)
	err := s.db.NewSelect().Model(build).
		Where(`"branch_or_tag_id" = ?`, branchOrTagID).Where(`"variant_id" = ?`, variantID).Scan(ctx)
	if err == nil {
		return build, nil
	}
	if !database.IsNoRows(err) {
		return nil, fmt.Errorf("look up what a scan is filed against: %w", err)
	}

	build = &Build{BranchOrTagID: branchOrTagID, VariantID: variantID, CreatedAt: now()}
	if _, err := s.db.NewInsert().Model(build).Exec(ctx); err != nil {
		if database.IsDuplicate(err) {
			// Two pipelines filed the first scan for this pair at once. The
			// row the other one wrote is the row: the read above and this
			// write are two statements, so both found nothing and both
			// inserted, and the unique index refused whichever arrived
			// second. Nothing here is the loser's to report.
			return s.ExistingBuild(ctx, branchOrTagID, variantID)
		}
		return nil, fmt.Errorf("record that this release is built as this variant: %w", err)
	}
	return build, nil
}

func now() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }

// Build is one release built as one variant. It is what a scan is filed
// against, and what everything downstream points at, so a single identifier
// runs from a scan through to a finding.
type Build struct {
	bun.BaseModel `bun:"table:build,alias:b"`

	ID            int64     `bun:"id,pk,autoincrement"`
	BranchOrTagID int64     `bun:"branch_or_tag_id,notnull"`
	VariantID     int64     `bun:"variant_id,notnull"`
	CreatedAt     time.Time `bun:"created_at,notnull"`
	// LastScanID is which scan last wrote here, and taking it is how two
	// workers applying two scans of one build are kept apart.
	LastScanID *int64 `bun:"last_scan_id"`
	// LastRunID is the same thing for the pass that records what a scanner
	// found. It is a separate write over the same build, so it needs its own
	// hold on the row.
	LastRunID *int64 `bun:"last_run_id"`
}

// Placement is a build with everything above it named: what it is of, whether
// that line moves, and what to call the thing a scan is about when the scan
// does not name it.
type Placement struct {
	Product     string
	BranchOrTag string
	Kind        Kind
	Variant     string
	// Moves says whether the line this was filed against is one that advances.
	// A branch is superseded by the next build; a tag never is, so what it
	// shipped has to be answerable years later.
	Moves bool
	// ProductID is what a visibility rule is asked about.
	ProductID int64
	// Addressed is the same three levels as an address names them, which is
	// the matched form rather than the one a reader is shown. A message
	// carrying a link needs both: the names above for the sentence, and these
	// for the address.
	Addressed struct {
		Product, BranchOrTag, Variant string
	}
}

// Describe reads back what a build is.
func (s *Store) Describe(ctx context.Context, buildID int64) (*Placement, error) {
	var t Build
	if err := s.db.NewSelect().Model(&t).Where(`"id" = ?`, buildID).Scan(ctx); err != nil {
		return nil, missingOr(err, fmt.Sprintf("build %d", buildID),
			fmt.Sprintf("look up build %d", buildID))
	}
	var v Variant
	if err := s.db.NewSelect().Model(&v).Where(`"id" = ?`, t.VariantID).Scan(ctx); err != nil {
		return nil, missingOr(err, fmt.Sprintf("variant %d", t.VariantID),
			fmt.Sprintf("look up the variant build %d is built as", buildID))
	}
	var st BranchOrTag
	if err := s.db.NewSelect().Model(&st).Where(`"id" = ?`, t.BranchOrTagID).Scan(ctx); err != nil {
		return nil, missingOr(err, fmt.Sprintf("branch or tag %d", t.BranchOrTagID),
			fmt.Sprintf("look up the release build %d belongs to", buildID))
	}
	var p Product
	if err := s.db.NewSelect().Model(&p).Where(`"id" = ?`, st.ProductID).Scan(ctx); err != nil {
		return nil, missingOr(err, fmt.Sprintf("product %d", st.ProductID),
			fmt.Sprintf("look up the product release %d belongs to", st.ID))
	}
	placed := &Placement{
		Product: p.DisplayName, BranchOrTag: st.DisplayName, Kind: st.Kind, Variant: v.DisplayName,
		Moves: st.Kind == Branch, ProductID: p.ID,
	}
	placed.Addressed.Product, placed.Addressed.BranchOrTag, placed.Addressed.Variant =
		p.Name, st.Name, v.Name
	return placed, nil
}

// ProductByID finds a product by its row.
//
// Used where something already holds an identifier and needs the name to show:
// a credential says which product it may send for, and an operator reading the
// list wants the name they declared rather than a number.
func (s *Store) ProductByID(ctx context.Context, id int64) (*Product, error) {
	p := new(Product)
	if err := s.db.NewSelect().Model(p).Where(`"id" = ?`, id).Scan(ctx); err != nil {
		return nil, missingOr(err, fmt.Sprintf("product %d", id),
			fmt.Sprintf("look up product %d", id))
	}
	return p, nil
}

// ExistingBuild finds a release built as a variant, without recording one.
//
// Reading is not filing. Asking what is open against a build that has never
// been scanned should not create the record that says it was.
func (s *Store) ExistingBuild(ctx context.Context, branchOrTagID, variantID int64) (*Build, error) {
	build := new(Build)
	err := s.db.NewSelect().Model(build).
		Where(`"branch_or_tag_id" = ?`, branchOrTagID).Where(`"variant_id" = ?`, variantID).Scan(ctx)
	if err != nil {
		return nil, missingOr(err, "nothing has been filed against this build",
			"look up what is filed against this build")
	}
	return build, nil
}

// ProductsCalled is the name each of these products goes by, as an address
// takes it.
//
// Beside ProductNames, which answers the display name. The two are different
// questions, and a caller wanting one and handed the other gets a word that
// does not resolve.
//
// Batched for the reason ProductNames is, and stated there.
func (s *Store) ProductsCalled(ctx context.Context, ids []int64) (map[int64]string, error) {
	called, err := database.NamesByID(ctx, s.db, `"product"`, `"name"`, ids)
	if err != nil {
		return nil, fmt.Errorf("read what these products are called: %w", err)
	}
	return called, nil
}

// ProductNames resolves products to their display names, for showing which
// product a row is about.
//
// Batched for the same reason people are: the lists that need it are long, and
// a query per row is how a page of fifty becomes fifty-one round trips.
func (s *Store) ProductNames(ctx context.Context, ids []int64) (map[int64]string, error) {
	names, err := database.NamesByID(ctx, s.db, `"product"`,
		database.Composed(ShownExpr("product")), ids)
	if err != nil {
		return nil, fmt.Errorf("read which products these are: %w", err)
	}
	return names, nil
}

// ReadsBuild refuses a subject who may not read what one build sent or what
// was filed against it, by the rule access.Subject.ReadsBuild states. A build
// nobody declared is ErrNotFound.
func ReadsBuild(ctx context.Context, db bun.IDB, subject access.Subject, buildID int64) error {
	_, err := readsBuild(ctx, db, subject, buildID)
	return err
}

// ReadsBuildIn is ReadsBuild for a build its caller names as one of a product:
// a build of another product is refused, so a check made against the product
// holds for the build.
func ReadsBuildIn(ctx context.Context, db bun.IDB, subject access.Subject, productID, buildID int64) error {
	of, err := readsBuild(ctx, db, subject, buildID)
	if err != nil {
		return err
	}
	if of != productID {
		return access.Denied(fmt.Sprintf("read what a build of product %d sent", productID))
	}
	return nil
}

// readsBuild is ReadsBuild, answering the build's product.
func readsBuild(ctx context.Context, db bun.IDB, subject access.Subject, buildID int64) (int64, error) {
	var build struct {
		ProductID     int64 `bun:"product_id"`
		BranchOrTagID int64 `bun:"branch_or_tag_id"`
		VariantID     int64 `bun:"variant_id"`
	}
	if err := db.NewSelect().
		TableExpr(`"build" AS "b"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		ColumnExpr(`"st"."product_id", "b"."branch_or_tag_id", "b"."variant_id"`).
		Where(`"b"."id" = ?`, buildID).
		Scan(ctx, &build); err != nil {
		return 0, missingOr(err, fmt.Sprintf("build %d", buildID), fmt.Sprintf("look up which build %d is", buildID))
	}
	if !subject.ReadsBuild(build.ProductID, build.BranchOrTagID, build.VariantID) {
		return 0, access.Denied(fmt.Sprintf("read what a build of product %d sent", build.ProductID))
	}
	return build.ProductID, nil
}
