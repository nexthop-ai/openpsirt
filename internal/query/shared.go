// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"context"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/analysis"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
)

// Shared is the work the queries of one request have in common: a burndown,
// a trend by build date or a code finding trend over the same selection and
// window, or the code findings of a product's releases, is worked out once and read by every query asking it. It lives as
// long as the request and is never kept after it, so nothing it holds can go
// stale. Every query reading it asks with the same subject.
//
// The floor is worked out for every burndown where any query of the request
// needs it, so a backlog and its moves over one selection share one burndown
// whichever of them splits by fix_released. A burndown is read for its
// levels alone only where no query of the request reads a burndown's moves or
// projects one, so a backlog and its moves still share one whole burndown.
type Shared struct {
	floor bool
	whole bool
	mu    sync.Mutex
	work  map[string]*sharedWork
}

// sharedWork is one computation, worked out by the first query asking it
// while the rest wait.
type sharedWork struct {
	once  sync.Once
	value any
	err   error
}

// NewShared is the shared work of a request whose queries are these: the
// floor is worked out where any of them reads it.
func NewShared(asked []Checked) *Shared {
	out := &Shared{work: map[string]*sharedWork{}}
	for _, q := range asked {
		if q.every != nil && q.every.splitsFix(q.measures) {
			out.floor = true
		}
		if q.every != nil && q.every.readsBurndown() && !q.every.levelsOnly(q) {
			out.whole = true
		}
	}
	return out
}

// Sharing is the store answering through the work the request shares.
func (s *Store) Sharing(shared *Shared) *Store {
	return &Store{db: s.db, shared: shared}
}

// once is the value of a computation by its key, worked out where no query
// of the request has asked it yet. Without shared work each call computes.
func once[T any](s *Store, key string, compute func() (T, error)) (T, error) {
	if s.shared == nil {
		return compute()
	}
	s.shared.mu.Lock()
	w := s.shared.work[key]
	if w == nil {
		w = &sharedWork{}
		s.shared.work[key] = w
	}
	s.shared.mu.Unlock()
	w.once.Do(func() { w.value, w.err = compute() })
	if w.err != nil {
		var zero T
		return zero, w.err
	}
	return w.value.(T), nil
}

// burndown is the burndown over a selection and window, read for its levels
// at the end of each period of levels where that is set. Shared, it carries
// the floor where any query of the request reads it, and is read whole where
// any query of the request reads a burndown's moves or projects one; a query
// not splitting by fix_released, or reading levels alone, answers the same
// either way. The step is part of the key, so a read for levels is never
// handed to a query reading the whole burndown.
func (s *Store) burndown(ctx context.Context, subject access.Subject, scope finding.Scope, since time.Time,
	least string, within finding.Within, floor bool, levels *finding.Step) (*finding.Burndown, error) {
	if s.shared != nil {
		floor = s.shared.floor
		if s.shared.whole {
			levels = nil
		}
	}
	return once(s, "burndown "+keyOf(scope, since, least, within, floor, levels), func() (*finding.Burndown, error) {
		if levels != nil {
			return finding.NewStore(s.db).BurndownLevels(ctx, subject, scope, since, least, within, floor, *levels)
		}
		return finding.NewStore(s.db).Burndown(ctx, subject, scope, since, least, within, floor)
	})
}

// builtTrend is the trend by build date over a selection and window.
func (s *Store) builtTrend(ctx context.Context, subject access.Subject, scope finding.Scope,
	within finding.Within, step finding.Step, since time.Time) (*ingest.BuiltTrended, error) {
	return once(s, "built "+keyOf(scope, within, step, since), func() (*ingest.BuiltTrended, error) {
		return ingest.NewStore(s.db).BuiltTrend(ctx, subject, scope, within, step, since)
	})
}

// codeTrend is the code finding trend over a selection and window.
func (s *Store) codeTrend(ctx context.Context, subject access.Subject, scope analysis.Scope,
	since time.Time, step time.Duration, steps int) (*analysis.Trended, error) {
	return once(s, "code "+keyOf(scope, since, step, steps), func() (*analysis.Trended, error) {
		return analysis.Trend(ctx, s.db, subject, scope, since, step, steps)
	})
}

// releases is the code findings of each release of a product, the most
// recent read of them where read is set.
type releases struct {
	each []analysis.Release
	cut  bool
}

func (s *Store) byRelease(ctx context.Context, subject access.Subject, scope analysis.Scope,
	read int) ([]analysis.Release, bool, error) {
	got, err := once(s, "releases "+keyOf(scope, read), func() (releases, error) {
		each, cut, err := analysis.ByRelease(ctx, s.db, subject, scope, read)
		return releases{each: each, cut: cut}, err
	})
	return got.each, got.cut, err
}

// keyOf writes values as a key, every field of a structure included, a
// pointer by what it points at and a time by its instant, so two selections
// key alike exactly where every part of them is equal, whatever fields the
// structure holds.
func keyOf(values ...any) string {
	var b strings.Builder
	for _, v := range values {
		writeKey(&b, reflect.ValueOf(v))
		b.WriteByte('|')
	}
	return b.String()
}

var timeType = reflect.TypeFor[time.Time]()

func writeKey(b *strings.Builder, v reflect.Value) {
	if !v.IsValid() {
		b.WriteString("<nil>")
		return
	}
	if v.Type() == timeType {
		// A time's location is a pointer whose address means nothing, so it
		// is keyed by its instant alone.
		if v.CanInterface() {
			b.WriteString(strconv.FormatInt(v.Interface().(time.Time).UnixNano(), 10))
			return
		}
		panic("a time in an unexported field cannot be keyed")
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			b.WriteString("<nil>")
			return
		}
		writeKey(b, v.Elem())
	case reflect.Struct:
		b.WriteByte('{')
		for i := range v.NumField() {
			b.WriteString(v.Type().Field(i).Name)
			b.WriteByte(':')
			writeKey(b, v.Field(i))
			b.WriteByte(',')
		}
		b.WriteByte('}')
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			b.WriteString("<nil>")
			return
		}
		b.WriteByte('[')
		for i := range v.Len() {
			writeKey(b, v.Index(i))
			b.WriteByte(',')
		}
		b.WriteByte(']')
	case reflect.String:
		b.WriteString(strconv.Quote(v.String()))
	case reflect.Bool:
		b.WriteString(strconv.FormatBool(v.Bool()))
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		b.WriteString(strconv.FormatInt(v.Int(), 10))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		b.WriteString(strconv.FormatUint(v.Uint(), 10))
	case reflect.Float32, reflect.Float64:
		b.WriteString(strconv.FormatFloat(v.Float(), 'g', -1, 64))
	default:
		panic(fmt.Sprintf("a %s cannot be keyed", v.Kind()))
	}
}
