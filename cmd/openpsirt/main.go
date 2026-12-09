// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Command openpsirt serves the OpenPSIRT API.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/analysis"
	"github.com/nexthop-ai/openpsirt/internal/attach"
	"github.com/nexthop-ai/openpsirt/internal/config"
	"github.com/nexthop-ai/openpsirt/internal/currency"
	"github.com/nexthop-ai/openpsirt/internal/cverecord"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/directory"
	"github.com/nexthop-ai/openpsirt/internal/distrorecord"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/httpapi"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/issuedate"
	"github.com/nexthop-ai/openpsirt/internal/notify"
	"github.com/nexthop-ai/openpsirt/internal/patchbranch"
	"github.com/nexthop-ai/openpsirt/internal/queue"
	"github.com/nexthop-ai/openpsirt/internal/scanner"
	"github.com/nexthop-ai/openpsirt/internal/schema"
	"github.com/nexthop-ai/openpsirt/internal/setting"
	"github.com/nexthop-ai/openpsirt/internal/signin"
	"github.com/nexthop-ai/openpsirt/internal/signing"
	"github.com/nexthop-ai/openpsirt/internal/supplier"
	"github.com/nexthop-ai/openpsirt/internal/trail"
	"github.com/nexthop-ai/openpsirt/internal/upstream"
	"github.com/nexthop-ai/openpsirt/internal/version"
	"github.com/nexthop-ai/openpsirt/internal/webui"
)

func main() {
	if err := run(os.Args[1:], os.Environ(), os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "openpsirt: %v\n", err)
		os.Exit(1)
	}
}

// configUsage is what --config says about itself wherever it is accepted.
const configUsage = "read settings from this TOML file rather than the environment"

// configFlag sets where settings are read from, refusing an empty path. An
// empty one is what `--config "$CONF"` passes with CONF unset, and read as no
// file it would fall back to the environment and stop somewhere unrelated.
func configFlag(file *string) func(string) error {
	return func(path string) error {
		if path == "" {
			return errors.New("names no file")
		}
		*file = path
		return nil
	}
}

// run is the program, given its arguments and its environment in the form
// os.Environ gives it.
func run(args, environ []string, stdout, stderr *os.File) (err error) {
	fs := flag.NewFlagSet("openpsirt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "print the build and exit")
	dumpSpec := fs.Bool("openapi", false, "write the OpenAPI document to stdout and exit")
	var file string
	fs.Func("config", configUsage, configFlag(&file))
	if err := fs.Parse(args); err != nil {
		// A request for help is not a failure.
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if *showVersion {
		v := version.Get()
		_, err := fmt.Fprintf(stdout, "OpenPSIRT %s (%s, built %s, %s)\n", v.Version, v.Commit, v.Date, v.Go)
		return err
	}

	// A subcommand this does not know is refused rather than ignored.
	// Ignored, `openpsirt migrat` would start the server — a typo in a job
	// meant to apply migrations and nothing else, answering requests against
	// whatever schema is there. runMigrate refuses an action it does not
	// know in the same way.
	//
	// Each subcommand takes --config after its name as well as before it, so
	// `openpsirt migrate up --config f` names the file where it is written.
	command, action, operand := "serve", "", ""
	if fs.NArg() > 0 {
		command = fs.Arg(0)
		if command != "serve" && command != "migrate" && command != "records" && command != "health" {
			return fmt.Errorf("unknown command %q: the commands are \"serve\", \"migrate\", "+
				"\"records\" and \"health\"", command)
		}
		rest := fs.Args()[1:]
		for {
			sub := flag.NewFlagSet("openpsirt "+command, flag.ContinueOnError)
			sub.SetOutput(stderr)
			sub.Func("config", configUsage, configFlag(&file))
			if err := sub.Parse(rest); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return nil
				}
				return err
			}
			if sub.NArg() == 0 {
				break
			}
			switch {
			case command == "serve" || command == "health":
				return fmt.Errorf("openpsirt %s: unexpected argument %q", command, sub.Arg(0))
			case action == "":
				action = sub.Arg(0)
			// Importing names the archive it reads, and nothing else takes a
			// second argument.
			case command == "records" && action == "import" && operand == "":
				operand = sub.Arg(0)
			default:
				return fmt.Errorf("openpsirt %s: unexpected argument %q", command, sub.Arg(0))
			}
			rest = sub.Args()[1:]
		}
	}

	var cfg config.Config
	if file == "" {
		cfg, err = config.Load(environ)
	} else {
		cfg, err = config.LoadFile(file, environ)
	}
	if err != nil {
		return err
	}
	if file != "" {
		// Every refusal from here on names a setting by its key in the file,
		// which is where somebody configuring by file changes it. Not the
		// refusal of the file itself, which names variables that are set.
		defer func() { err = config.InFile(err) }()
	}
	logger := newLogger(cfg, stderr)

	// Generating the document from the running registrations is what keeps it
	// from drifting away from the server. It needs no database.
	if *dumpSpec {
		_, api := httpapi.New(logger, nil, core.Deps{})
		doc, err := api.OpenAPI().YAML()
		if err != nil {
			return fmt.Errorf("render OpenAPI document: %w", err)
		}
		_, err = stdout.Write(doc)
		return err
	}

	ctx := context.Background()
	if command == "health" {
		return runHealth(ctx, cfg.Addr)
	}
	if command == "migrate" {
		return runMigrate(ctx, cfg, logger, stdout, action)
	}
	if command == "records" {
		return runRecords(ctx, cfg, logger, stdout, action, operand)
	}

	// Everything below this line is contacted before the server serves, and
	// all of it under one deadline, which starts again once an auto-migration
	// has put the schema in place.
	//
	// Unbounded, a hang here is silent and total. An endpoint that accepts the
	// connection and never answers holds PingContext for ever: the process is
	// up, nothing is served, and not one log line has been written — from
	// outside, the same thing as a slow image pull. A crash
	// loop that names what it could not reach is the failure a supervisor can
	// act on. Migrating is outside it — both the subcommand above and the
	// auto-migration below — because a schema change on a large table
	// legitimately takes longer than a deployment starts in.
	//
	// Each step says what it is about to do, for the same reason: a hang has
	// to name what it is hanging on.
	//
	// A stop signal ends the start as well as serving, from here on. The
	// migration is the step it matters for: an interrupted migration's
	// transaction is rolled back, and the next start applies it again.
	stopping, stopped := signal.NotifyContext(startedFrom(), os.Interrupt, syscall.SIGTERM)
	defer stopped()
	// A start a stop signal ended is a clean stop, wherever it was. What the
	// step it ended said about being stopped is logged rather than returned,
	// so a supervisor stopping a starting process does not read a failure.
	// Serving is past the start: a drain that overruns its grace after the
	// signal is returned, so the exit code says so.
	serving := false
	defer func() {
		if err != nil && !serving && stopping.Err() != nil {
			logger.Info("stopped before the start completed", "interrupted", err)
			err = nil
		}
	}()
	startup, settled := context.WithTimeout(stopping, cfg.StartupTimeout)
	defer settled()
	ctx = startup
	logger.Info("starting", "timeout", cfg.StartupTimeout)

	logger.Info("connecting to the database")
	db, err := openDatabase(ctx, cfg, logger)
	if err != nil {
		return startupFailed(err, "connecting to the database", cfg)
	}
	defer closeQuietly(db, logger)

	// The `migrate` subcommand above returns before any of this; what runs
	// below is the same work under `auto-migrate`, which the chart defaults
	// on. With it off, nothing listens until everything else has been
	// checked, so every refusal comes before the port opens.
	if !cfg.AutoMigrate {
		if err := schemaIsCurrent(ctx, db, logger); err != nil {
			return startupFailed(err, "checking the schema version", cfg)
		}
		watcher, err := schema.NewWatcher(db)
		if err != nil {
			return startupFailed(err, "preparing to watch the schema", cfg)
		}
		// Looked at before preparing, which writes, and again before
		// serving, since preparing can outlast an upgrade's notice.
		if err := lookBeforeServing(ctx, watcher.Look); err != nil {
			return startupFailed(err, "checking the schema before preparing to serve", cfg)
		}
		handler, beside, err := prepare(ctx, cfg, logger, db)
		if err != nil {
			return err
		}
		if err := lookBeforeServing(startup, watcher.Look); err != nil {
			return startupFailed(err, "checking the schema before serving", cfg)
		}
		// Opened answering as upgrading, so no request reaches the router
		// before a phase that a pause ends.
		server, err := listen(cfg, logger, httpapi.Upgrading())
		if err != nil {
			return err
		}
		server.answer(handler)
		serving = true
		return serveBeside(stopping, cfg, logger, server, beside.background,
			watchSchema(logger, watcher.Look, schema.WatchEvery))
	}

	// Migrating before serving means a request never arrives against a schema
	// the code does not expect. The port opens first, answering only that
	// the process is alive and upgrading, so a platform's health check passes
	// for as long as the migration runs, and a migration nobody ends is one
	// that finishes.
	//
	// Outside the startup deadline, and the deadline is why: a migration
	// adding an index to a large finding table takes longer than a deployment
	// starts in, so bounded at 60s it gives up, restarts, and begins the
	// migration again — for ever. A second replica waits on the migration
	// lease for as long as the first holds it, answering the same way.
	//
	// Every refusal that reads no database comes before the port opens and
	// before the migration, so a bad value is refused in seconds. The ones
	// that read the schema come after it, and each closes the port and fails
	// the start.
	from, err := configure(ctx, cfg, logger)
	if err != nil {
		return err
	}
	server, err := listen(cfg, logger, httpapi.Upgrading())
	if err != nil {
		return err
	}
	logger.Info("applying the schema")
	if err := applySchema(stopping, db, logger); err != nil {
		return server.abandon(cfg, logger, fmt.Errorf("applying the schema: %w", err))
	}
	// The deadline counts from the schema being in place, so the steps
	// after a long migration have the whole of it.
	settled()
	startup, settled = context.WithTimeout(stopping, cfg.StartupTimeout)
	defer settled()
	watcher, err := schema.NewWatcher(db)
	if err != nil {
		return server.abandon(cfg, logger, startupFailed(err, "preparing to watch the schema", cfg))
	}
	// Looked at before preparing, which writes, and again before serving,
	// since preparing can outlast an upgrade's notice.
	if err := lookBeforeServing(startup, watcher.Look); err != nil {
		return server.abandon(cfg, logger, startupFailed(err, "checking the schema before preparing to serve", cfg))
	}
	handler, beside, err := prepareFrom(startup, cfg, logger, db, from)
	if err != nil {
		return server.abandon(cfg, logger, err)
	}
	if err := lookBeforeServing(startup, watcher.Look); err != nil {
		return server.abandon(cfg, logger, startupFailed(err, "checking the schema before serving", cfg))
	}
	server.answer(handler)
	logger.Info("serving")
	serving = true
	return serveBeside(stopping, cfg, logger, server, beside.background,
		watchSchema(logger, watcher.Look, schema.WatchEvery))
}

// applySchema brings the database up to the schema this build expects as a
// start begins. A variable only so a test can hold a migration open; nothing
// in the application changes it.
var applySchema = schema.Up

// startedFrom is the context a start and the server under it descend from. A
// variable only so a test can stand a canceled context in for a stop signal,
// which takes the same path; nothing in the application changes it.
var startedFrom = context.Background

// refreshStatistics asks the engine to analyze every table. A database last
// opened by a release that kept no statistics, copied in from elsewhere, or
// partly rebuilt by an upgrade, has estimates that describe nothing until the
// engine is asked.
//
// Stale estimates make a statement slow rather than wrong, so a refresh that
// fails is logged and the start goes on. It has a quarter of the startup
// deadline, so that one running long leaves the rest of the start its time.
func refreshStatistics(ctx context.Context, cfg config.Config, logger *slog.Logger, db *database.DB) {
	if cfg.StartupTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.StartupTimeout/4)
		defer cancel()
	}
	database.AnalyzeAndLog(ctx, db, logger, "")
}

// prepare is everything a start does after the schema is in place and before
// it serves: what configure works out from the configuration alone, and then
// the planner's statistics, the administrators and group mappings named in
// configuration, the queue and the passes.
//
// Apart from run so that each refusal it makes is reachable by a test with a
// database and a configuration in hand, rather than only by starting the
// program.
func prepare(ctx context.Context, cfg config.Config, logger *slog.Logger,
	db *database.DB) (http.Handler, passes, error) {

	from, err := configure(ctx, cfg, logger)
	if err != nil {
		return nil, passes{}, err
	}
	return prepareFrom(ctx, cfg, logger, db, from)
}

// configured is what a start works out from the configuration alone, without
// the database.
type configured struct {
	providers map[string]signin.Provider
	files     attach.Storage
	published *directory.Store
	pages     fs.FS
	queueing  queue.Options
	// signer signs the published documents. Nil where they go unsigned.
	signer *signing.Signer
}

// configure makes every refusal a start makes that reads no database: the
// sign-in providers and the address they return to, the stores, the
// interface, the queue's sizes against the scanner's timeout, and the key
// published documents are signed with.
//
// Apart from prepareFrom so that, where the process applies the schema itself,
// a bad value is refused before the migration rather than after it.
func configure(ctx context.Context, cfg config.Config, logger *slog.Logger) (configured, error) {
	// Providers are built at startup so a misconfigured one stops the process
	// rather than producing a deployment whose sign-in fails later, in a way
	// only the person trying to sign in ever sees.
	providers, err := signInProviders(ctx, cfg, logger)
	if err != nil {
		return configured{}, err
	}
	if err := returnsTo(providers, cfg.BaseURL); err != nil {
		return configured{}, err
	}

	// The store for files hanging off an issue. Nothing configured is the
	// ordinary case: attachments are off and everything else works.
	logger.Info("checking the attachment store")
	files, err := attachmentStore(ctx, cfg, logger)
	if err != nil {
		return configured{}, err
	}

	// Where the advisories that have gone out are written for somebody else
	// to serve. Nothing configured is the ordinary case: documents are
	// generated and handed over, and no directory is written.
	logger.Info("checking the published advisory directory store")
	published, err := directoryStore(ctx, cfg, logger)
	if err != nil {
		return configured{}, err
	}

	// An API-only build serves no page and says so once; a binary whose
	// embedded interface cannot be read at all is broken and refuses to
	// start. Two different states, told apart here, because serving nothing
	// on purpose and serving nothing by accident look identical from a
	// browser.
	pages, err := webui.Files()
	switch {
	case errors.Is(err, webui.ErrNoInterface):
		logger.Info("serving the API only", "why", err)
		pages = nil
	case err != nil:
		return configured{}, fmt.Errorf("the interface built into this binary could not be read: %w", err)
	}

	queueing := queue.DefaultOptions()
	// The sizes the deployment sets. The queue's depth is not among
	// these: it is a stored setting, so an operator meeting a refused upload
	// has a remedy that does not need a restart.
	queueing.MaxAttempts = cfg.QueueMaxAttempts
	queueing.ClaimTimeout = cfg.QueueClaimTimeout
	queueing.Heartbeat = cfg.QueueHeartbeat
	queueing.MaxHold = cfg.QueueMaxHold
	queueing.Backoff = cfg.QueueBackoff
	if err := queueing.Check(); err != nil {
		return configured{}, err
	}
	// The ceiling on one hold is what cuts a long scan off, and it is the only
	// bound here that can: the claim is renewed for as long as the scan runs,
	// so the claim timeout never reaches it. A scanner allowed to run past the
	// ceiling would be killed mid-run on every attempt and the job would fail
	// with nothing saying why, so the two are compared where both are in hand
	// rather than left to a documentation row.
	if cfg.ScannerTimeout >= queueing.MaxHold {
		return configured{}, fmt.Errorf(
			"OPENPSIRT_SCANNER_TIMEOUT is %s, which is not below the %s a worker may hold "+
				"one job for — a scan allowed to run that long is killed before it finishes",
			cfg.ScannerTimeout, queueing.MaxHold)
	}

	signer, err := publishingKey(cfg)
	if err != nil {
		return configured{}, err
	}
	return configured{
		providers: providers, files: files, published: published, pages: pages,
		queueing: queueing, signer: signer,
	}, nil
}

// prepareFrom is the part of a start that needs the schema in place, given
// what configure worked out.
func prepareFrom(ctx context.Context, cfg config.Config, logger *slog.Logger,
	db *database.DB, from configured) (http.Handler, passes, error) {

	providers, files, published, pages, queueing :=
		from.providers, from.files, from.published, from.pages, from.queueing

	refreshStatistics(ctx, cfg, logger, db)

	// Named administrators are granted at every start, which is what makes
	// this the way back in rather than a one-time setup step.
	// Each one named or no longer named is recorded in the administrative
	// trail, against configuration.
	unnamed, err := trail.NameAdministrators(ctx, db.DB, cfg.BootstrapAdmins)
	if err != nil {
		return nil, passes{}, startupFailed(err, "granting the administrators named in configuration", cfg)
	}
	if len(cfg.BootstrapAdmins) > 0 {
		logger.Info("administrators granted from configuration", "count", len(cfg.BootstrapAdmins))
	}
	// Taking administration away is also said in the log, where an operator
	// who just edited the configuration is looking.
	for _, identity := range unnamed {
		logger.Warn("administration named in configuration withdrawn: no longer named",
			"identity", identity)
	}

	// Group mappings are applied at every start, and decide where roles come
	// from: any mapping means groups, none means an administrator assigns
	// them. Each change is recorded in the administrative trail against
	// configuration, and the whole map is logged, because a group whose
	// spelling is wrong grants nothing and says nothing.
	//
	// A deployment that cannot reach its own administration has one route
	// back — editing the database by hand — and nobody discovers that at a
	// good moment. Applying the mappings refuses one, and changes nothing
	// when it does.
	mapped, mode, err := trail.MapGroups(ctx, db.DB, cfg.GroupRoles, finding.HandBack)
	switch {
	case errors.Is(err, access.ErrNobodyAdministers) && len(cfg.GroupRoles) > 0:
		return nil, passes{}, fmt.Errorf("nobody can administer this deployment: OPENPSIRT_GROUP_ROLES maps no " +
			"group to admin, and OPENPSIRT_BOOTSTRAP_ADMINS names nobody who can. Map a group to " +
			"admin or name somebody there, and start again")
	case errors.Is(err, access.ErrNobodyAdministers):
		return nil, passes{}, fmt.Errorf("nobody can administer this deployment: nobody holds administration, " +
			"and OPENPSIRT_BOOTSTRAP_ADMINS names nobody who can. Name somebody there and start again")
	case err != nil:
		return nil, passes{}, startupFailed(err, "applying the group mappings named in configuration", cfg)
	}
	for _, mapping := range cfg.GroupRoles {
		logger.Info("group mapped", "mapping", mapping.String(), "grants", mapping.Grants)
	}
	for _, mapping := range mapped.Removed {
		logger.Warn("group mapping withdrawn: configuration no longer states it",
			"mapping", mapping.String(), "grants", mapping.Grants)
	}
	settings := setting.NewStore(db.DB)
	// A row under a setting's former name is one an earlier release wrote
	// after the upgrade renamed it, and is read only while the new name is unset.
	formers, err := settings.FormerNames(ctx)
	if err != nil {
		return nil, passes{}, startupFailed(err, "reading settings held under a former name", cfg)
	}
	for _, f := range formers {
		if f.Shadowed {
			logger.Warn("a setting is held under its former name and its new one: the new one is read",
				"former", f.Former, "setting", f.Name)
			continue
		}
		logger.Warn("a setting is held under its former name and is read from there: set it under its new name",
			"former", f.Former, "setting", f.Name)
	}
	rights := httpapi.Rights(db.DB)
	logger.Info("roles are assigned", "mode", mode)

	// One provider at a time is a rule across time, not only at one instant
	// (REQ-41). A deployment pointed at a second provider reads identifiers
	// the first issued as though this one had issued them, and two providers
	// do not agree on what any given identifier names — so the first person
	// to sign in redeems whatever the identifier they happen to hold was
	// bound to. Nothing at sign-in time can tell that from an ordinary
	// arrival, which is why it is refused here.
	if err := onlyTheBoundProvider(ctx, rights, providers); err != nil {
		return nil, passes{}, err
	}

	work := queue.New(db, queueing)
	// Refused before anything is claimed or leased: those compare moments
	// one replica wrote with another's clock.
	if err := work.CheckClock(ctx); err != nil {
		return nil, passes{}, err
	}
	// Named before the handler is built as well as before the workers are:
	// work that must happen once — rewriting deadlines after a policy
	// change — is held by one replica, and the name is what holds it.
	name := workerName()
	// The names this deployment calls its own, and so never sends to a public
	// package index. Derived from the namespace it publishes under, which is
	// the one place it has already said who it is, and unioned with whatever
	// else the deployment stated. What a scan was about is folded in as the
	// pass runs, because that comes from the database rather than from here.
	ours := currency.Ourselves(cfg.PublisherNamespace, cfg.UpstreamInternal)
	// The chat platforms this deployment holds a credential for, which a
	// destination and a person's own settings are checked against.
	chats := chatPlatforms(cfg, logger)
	// The security documents served to anybody, and the pass that writes
	// them. Neither where the deployment publishes nothing, which is the
	// default.
	surface, documents := publishing(cfg, db.DB, name, logger, from.signer)
	handler, _ := httpapi.New(logger, db.Validate, core.Deps{
		DB: db, Queue: work, Replica: name,
		Interface: core.Interface{Files: pages},
		// The bounds the upload operations refuse a request by, before the
		// background readers apply the same ones to what was taken.
		Limits:   cfg.Limits(),
		Analysis: cfg.AnalysisLimits(), AnalysisDocuments: cfg.AnalysisMaxDocuments,
		// The resolver reads through a store that bounds a derived grant to
		// the session lifetime. A browser re-derives its roles at every
		// sign-in; a personal token never signs in, so without a bound a
		// group somebody left keeps granting them roles through that token
		// for as long as it lasts. The same window, resolved the same way, for
		// both ways in — including the administrator's setting, which is the
		// one that decides and is read per request rather than at startup.
		Access: access.NewResolver(
			rights.DerivingWithin(httpapi.DerivedWindow(settings, cfg.SessionLifetime)),
			access.Trust{
				Header: cfg.TrustedHeader, From: cfg.TrustedSources,
				GroupsHeader: cfg.TrustedGroupsHeader, GroupsDelimiter: cfg.TrustedGroupsDelimiter,
			}).WithLogger(logger).WithMode(settings.Mode()).OverPlainHTTP(cfg.PlainHTTP),
		Providers:       providers,
		BaseURL:         cfg.BaseURL,
		PlainHTTP:       cfg.PlainHTTP,
		SessionLifetime: cfg.SessionLifetime,
		Publisher:       publishesAs(cfg),
		Mode:            settings.Mode(),
		Files:           files,
		// The names that never leave, derived once here and read by the pass
		// that asks and by the report saying what it held back. Two
		// derivations of one boundary would be two boundaries the first time
		// either moved.
		Ours:          ours,
		Excluded:      cfg.OutboundExcluded,
		PatchBranches: cfg.PatchBranches,
		Chats:         notify.Offering(chats),
		Published:     surface,
	})

	// Every replica serves, reads and scans. Separate worker deployments would
	// be more things to run and more things to get wrong for an installation
	// this size, and the queue already stops two of them taking the same work.
	// An upload that changed much of what a build is made of is the one thing
	// an inventory arriving is worth interrupting anybody for. Wired here for
	// the reason the lapse notice below is: reading a document and telling
	// somebody about it are separate concerns.
	reader := ingest.NewReader(db, work, cfg.Limits(), logger, name).
		Telling(notify.Movements(db.DB, logger))
	// A scan that moves the code out from under somebody's decision hands
	// them work back that they did nothing to cause, so they are told.
	// Wired here rather than inside the scanner: what a scan does and how
	// anybody hears about it are separate concerns, and the notification
	// pass reads what has been ingested, so a scanner reaching it directly
	// would close a cycle between the two.
	runner := scanner.NewRunner(db, work, scanner.Grype{
		Path: cfg.ScannerPath, Timeout: cfg.ScannerTimeout, Limits: cfg.ScannerLimits(),
	}, logger, name).
		Telling(notify.Lapses(db.DB, logger)).
		TellingSuperseded(notify.Superseded(db.DB, logger)).
		Narrowing(cverecord.NewHeld(cfg.RecordsDir)).
		Distributing(distrorecord.NewHeld(scanner.GrypeData(os.Environ())))
	// Keeps the CVE record snapshot current with the CVE List, the way the
	// scanner keeps its own data, in a directory on the scanner's volume: each
	// replica's own on scratch space, shared where the replicas mount one
	// claim, which the rename that replaces it keeps safe. Nil where fetching
	// is off, which leaves the snapshot an operator placed there.
	var records *cverecord.Fetcher
	if cfg.RecordsUpdate {
		records = cverecord.NewFetcher(cfg.RecordsDir, logger)
	}
	// Asks public indexes what upstream has released. Started whatever the
	// setting says and does nothing until it is turned on: the setting is
	// read each cycle, so turning this off takes effect without a
	// redeploy, which matters more than turning it on does.
	//
	// Started on every replica and asking on one: the politeness this pass
	// is built around is a rate per deployment, so which replica asks is
	// settled by a lease rather than by all of them asking at once.
	current := currency.NewRefresher(db.DB, logger, name, ours, cfg.OutboundExcluded)
	// Asks OSV when each issue was published and last modified. On unless
	// the deployment turns it off, read each cycle; one replica asks, under
	// a lease of its own.
	dates := issuedate.NewPass(db.DB, logger, name)
	// Places work nobody holds onto the team an assignment rule names. Queued
	// work rather than part of the request that saved the rule: one rule
	// sweeps thousands of findings, and saving a form must not hold a
	// transaction open across the estate.
	assigning := finding.NewSweeper(db, work, logger, name)
	rewriting := finding.NewRewriter(db, work, logger, name)
	// Applies what an analyzer reported against a build, once the build has
	// an inventory to place the results on, and tells the product's security testing
	// readers of a run that dropped sharply.
	analyze := analysis.NewWorker(analysis.NewApplier(db).TellingDrops(notify.AnalysisDrops(db.DB, logger)).
		TellingLapses(notify.Lapses(db.DB, logger)),
		work, logger, name)
	// The tool's own health. It needs nothing configured, which is the point:
	// an operator who never set up mail is exactly the one who would otherwise
	// never hear that a build stopped being scanned.
	watch := notify.NewWatch(db.DB, logger)
	// Asks for everything tracked to be scanned again against the day's
	// vulnerability data. Started on every replica and asking on one, by
	// the same lease the upstream pass uses: two replicas asking would put
	// two scans of one build on the queue and the second would find
	// nothing to do.
	schedule := scanner.NewSchedule(db, work, logger, name)
	// Reads what configured suppliers publish about their own flaws. Started
	// whatever is configured and doing nothing where nothing is: the
	// suppliers are read each cycle, so naming one takes effect without a
	// redeploy and so does withdrawing one. Started on every replica and
	// reaching out on one, holding a lease of its own the way the two passes
	// above hold theirs: the politeness it keeps to is a rate per deployment
	// rather than per replica.
	suppliers := supplier.NewPass(db.DB, logger, name, cfg.Limits(), cfg.OutboundExcluded)
	// Reads what the upstream each product trusts publishes, and runs that
	// product's builds again where it moved. Started whatever is configured
	// and doing nothing where no product trusts one; one replica reaches out,
	// by a lease of its own.
	// The system's certificate authorities check an upstream, as they check
	// every host this process reaches.
	forks := upstream.NewPass(db.DB, work, logger, name, cfg.Limits(), nil)
	// Fetches the repositories patch links point into and records which
	// branches each linked commit is on. Started either way and doing nothing
	// unless the deployment turned it on. One replica fetches, settled by a
	// lease, because the copies are that replica's disk and a fetch of a large
	// tree is not work to do twice.
	branches := patchbranch.NewPass(db.DB, logger, name, patchbranch.Options{
		Dir: cfg.PatchDir, Quota: int64(cfg.PatchQuota), Excluded: cfg.OutboundExcluded,
		On: cfg.PatchBranches,
	})
	// The messages that leave the application, where an operator configured
	// somewhere for it to go. Nil when they did not, which is ordinary rather
	// than broken: the notification area is the channel that always exists.
	post := notify.NewPost(db.DB, mailChannel(cfg, logger), cfg.BaseURL, logger, name)
	// One signed request per notification, to whatever destinations an
	// administrator configured. Started whatever is configured and does
	// nothing where nothing is: the destinations are read each cycle, so
	// adding one takes effect without a redeploy.
	outward := notify.NewSignal(db.DB, cfg.BaseURL, logger, name)
	// Channel posts and direct messages on the chat platforms this deployment
	// holds a credential for. Nil where it holds none, which is ordinary.
	talk := notify.NewTalk(db.DB, chats, cfg.BaseURL, logger, name)
	// Removes uploads nothing ever referred to. Nil where this deployment
	// holds no files, which is ordinary.
	keeper := attach.NewKeeper(db.DB, files, logger, 0)
	// Fails the jobs whose worker never came back. Nothing else is the
	// moment to notice: a worker that was killed reports nothing, so the row
	// would sit claimed for ever and read everywhere else as work in progress.
	undertaker := queue.NewUndertaker(work, queue.NewLeases(db.DB), name, logger)
	// Writes the advisories that have gone out where somebody else's web
	// server can serve them. Nil where this deployment publishes no
	// directory, which is ordinary.
	writer := directory.New(db.DB, published, publishesAs(cfg), directory.Config{
		List: cfg.DirectoryList, Mirror: cfg.DirectoryMirror,
	}, name, logger)
	// A store configured and nothing written to it. The address is refused
	// where it is read if a store is configured without one, so what is left
	// is the publisher, which is configured elsewhere and is what every
	// document in the directory names. Said here rather than left as a
	// directory that stays empty for ever.
	if published != nil && writer == nil {
		logger.Warn("a store for published advisories is configured and nothing is " +
			"written to it: set OPENPSIRT_PUBLISHER_NAME and OPENPSIRT_PUBLISHER_NAMESPACE")
	}
	return handler, passes{
		reader: reader, runner: runner, schedule: schedule, upstream: current, dates: dates,
		watch: watch, post: post, outward: outward, talk: talk, keeper: keeper, assigning: assigning, rewriting: rewriting, analyze: analyze,
		undertaker: undertaker, publish: writer, suppliers: suppliers, forks: forks,
		branches:  branches,
		records:   records,
		documents: documents,
		key:       signing.NewWatch(from.signer, logger),
	}, nil
}

// workerName identifies this process in a claim and as a lease's holder, so a
// job held by something that has since died can be told apart from one being
// worked on.
//
// The host and the process are what an operator reads, and neither tells two
// processes apart: in a container the process is the first one, and replicas
// sharing the host's network share its name. Random characters do, so two
// replicas never both hold one job or one lease.
func workerName() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	return fmt.Sprintf("%s/%d/%s", host, os.Getpid(), rand.Text()[:16])
}

// closeQuietly closes the database at shutdown. A failure here changes nothing
// about the exit, but silence would hide a genuinely stuck connection.
func closeQuietly(db *database.DB, logger *slog.Logger) {
	if err := db.Close(); err != nil {
		logger.Warn("closing the database", "error", err)
	}
}

// startupFailed names what the process was doing when it gave up.
//
// A deadline reached says only "context deadline exceeded", which names
// nothing an operator can go and look at. What they need is which of the
// things contacted before the server serves did not answer.
func startupFailed(err error, doing string, cfg config.Config) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("gave up %s after %s: %w", doing, cfg.StartupTimeout, err)
	}
	return err
}

func openDatabase(ctx context.Context, cfg config.Config, logger *slog.Logger) (*database.DB, error) {
	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("no database configured: set OPENPSIRT_DATABASE_URL")
	}
	target, err := database.ParseURL(cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	target.RequireEncryption = cfg.DBRequireEncryption
	db, err := database.OpenWithPool(ctx, target, database.Pool{
		MaxOpen:     cfg.DBMaxOpen,
		MaxIdle:     cfg.DBMaxIdle,
		IdleTimeout: cfg.DBIdleTimeout,
		Lifetime:    cfg.DBLifetime,
	})
	if err != nil {
		return nil, err
	}
	// The transport is logged because both drivers negotiate it
	// opportunistically and neither says which way it went, and this line is
	// where a deployment checks whether the connection to its findings is
	// encrypted.
	logger.Info("database connected",
		"engine", db.Server.Engine, "version", db.Server.Version,
		"transport", db.Server.Transport, "url", target.Redacted)
	// Only where the deployment has not stated that encryption is required: a
	// connection that did not get it is refused above where it has, so
	// reaching here means this is the state that was chosen.
	if db.Server.Engine.IsProduction() && db.Server.Transport == "none" {
		logger.Warn("the database connection is not encrypted",
			"engine", db.Server.Engine,
			"remedy", "ask for encryption in OPENPSIRT_DATABASE_URL: sslmode=verify-full, "+
				"or tls=true — and set "+database.RequiredEncryption+" to refuse a "+
				"connection that does not get it")
	}
	if !db.Server.Engine.IsProduction() {
		logger.Warn("this database is for development and testing only",
			"engine", db.Server.Engine)
	}
	return db, nil
}

// schemaIsCurrent refuses to serve against a schema this build is ahead of.
//
// Applying migrations separately is supported and is why the setting exists.
// It leaves a binary and a schema that move independently. A build carrying a
// migration the database lacks would start, grant administrators, answer the
// readiness probe and fail every request touching the new table; in a rolling
// deployment the probe passing retires the last replica that works.
//
// Refused at startup rather than through readiness, which is where every other
// startup condition is refused and what keeps the previous replica alive.
//
// A schema ahead of this build is refused too. A database is only ever
// upgraded, so a later release's schema is one this build may not read, and
// the way back to an earlier release is the backup taken before the upgrade.
//
// It compares version numbers, which is less than it sounds. Below 1.0 a
// schema change edits what declares the thing rather than adding a migration
// beside it, so two builds can carry the same highest version and different
// schemas — and an existing database then matches on the
// number while its columns are whatever the earlier build made. Nothing here
// can see that, which is why the line it logs names the version rather than
// calling the schema current.
func schemaIsCurrent(ctx context.Context, db *database.DB, logger *slog.Logger) error {
	if err := schema.NotBeforeTheBaseline(ctx, db); err != nil {
		return err
	}
	applied, err := schema.Version(ctx, db)
	if err != nil {
		return err
	}
	wanted, err := schema.Expected()
	if err != nil {
		return err
	}
	if applied < wanted {
		return fmt.Errorf(
			"the database is at schema version %d and this build expects %d: "+
				"run \"openpsirt migrate up\" with the same configuration, or set OPENPSIRT_AUTO_MIGRATE=true",
			applied, wanted)
	}
	if err := schema.NotAhead(ctx, db); err != nil {
		return err
	}
	logger.Info("automatic migration is off, and the schema version is the one this build expects",
		"version", applied)
	return nil
}

func newLogger(cfg config.Config, w *os.File) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	if cfg.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}
