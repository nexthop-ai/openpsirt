// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// recorder is a docker that records every command, answers each by its first
// two words, and fails the ones named.
type recorder struct {
	calls   [][]string
	envs    [][]string
	answers map[string]string
	failing map[string]bool
}

func (d *recorder) run(_ context.Context, env []string, args ...string) (string, error) {
	d.calls = append(d.calls, args)
	d.envs = append(d.envs, env)
	key := strings.Join(args[:min(2, len(args))], " ")
	if d.failing[key] {
		return "", errors.New("docker " + key + ": refused")
	}
	return d.answers[key], nil
}

// index is where the first command starting with the words given was run, or
// -1.
func (d *recorder) index(words ...string) int {
	return slices.IndexFunc(d.calls, func(c []string) bool {
		return len(c) >= len(words) && slices.Equal(c[:len(words)], words)
	})
}

func (d *recorder) removed() bool {
	return d.index("rm", "-f", "-v", serverName) >= 0 && d.index("volume", "rm", "-f", serverVolume) >= 0
}

func TestARehearsalServerKeepsItsDataOnDiskAndRunsTheImageGiven(t *testing.T) {
	if len(engineServers) == 0 {
		t.Fatal("no engine runs on a server, so this checked nothing")
	}
	for engine, s := range engineServers {
		const image = "engine:tag@sha256:abc"
		args, err := serverArgs(engine, image)
		if err != nil {
			t.Fatalf("%s: %v", engine, err)
		}
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "tmpfs") {
			t.Errorf("%s keeps its data in memory: %s", engine, joined)
		}
		if !slices.Contains(args, "type=volume,src="+serverVolume+",dst="+s.dataDir) {
			t.Errorf("%s keeps its data off the rehearsal's volume: %s", engine, joined)
		}
		at := slices.Index(args, image)
		if at < 0 || !slices.Equal(args[at+1:], s.flags) {
			t.Errorf("%s is not started from %s with its own flags after it: %s", engine, image, joined)
		}
		if !slices.Contains(args, s.adminEnv) || strings.Contains(joined, s.adminEnv+"=") {
			t.Errorf("%s's password is not named for docker to read from its environment: %s", engine, joined)
		}
		if !slices.Contains(args, "127.0.0.1::"+s.port) {
			t.Errorf("%s is not published on loopback alone: %s", engine, joined)
		}
	}
	if _, err := serverArgs("postgres", ""); err == nil {
		t.Error("a server with no image was started")
	}
	if _, err := serverArgs("sqlite", "x"); err == nil {
		t.Error("sqlite was given a server")
	}
}

func TestEachEngineServerRelaxesItsCommits(t *testing.T) {
	innodb := []string{"--innodb-flush-log-at-trx-commit=0", "--innodb-doublewrite=0", "--sync-binlog=0",
		"--skip-log-bin", "--innodb-buffer-pool-size=2G"}
	for engine, c := range map[string]struct{ want, refused []string }{
		"postgres": {want: []string{"fsync=off", "synchronous_commit=off", "full_page_writes=off"}},
		"mysql":    {want: append(slices.Clone(innodb), "--mysqlx=OFF", "--performance-schema=OFF")},
		// MariaDB has no X protocol and refuses an option naming it.
		"mariadb": {want: innodb, refused: []string{"--mysqlx=OFF"}},
	} {
		flags := engineServers[engine].flags
		for _, w := range c.want {
			if !slices.Contains(flags, w) {
				t.Errorf("%s runs without %s: %v", engine, w, flags)
			}
		}
		for _, r := range c.refused {
			if slices.Contains(flags, r) {
				t.Errorf("%s runs with %s: %v", engine, r, flags)
			}
		}
	}
}

func TestTheServerImageIsTheTestServersOwn(t *testing.T) {
	// The images are pinned once, in mk/engines.mk, and the rehearsal is
	// handed the one its engine's test server runs.
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not available")
	}
	read := func(variable, engine string) string {
		t.Helper()
		c := exec.CommandContext(t.Context(), "make", "-s", "--no-print-directory", "-C", "../../..", //nolint:gosec // G204: this repository's own makefile
			"--eval", "rehearsal-print: ; @echo '$("+variable+")'", "rehearsal-print", "ENGINE="+engine)
		out, err := c.Output()
		if err != nil {
			t.Fatalf("make: %v", err)
		}
		return strings.TrimSpace(string(out))
	}
	pinned := map[string]string{"postgres": "ENGINE_PG_IMAGE", "mysql": "ENGINE_MYSQL_IMAGE", "mariadb": "ENGINE_MARIADB_IMAGE"}
	for engine := range engineServers {
		variable, ok := pinned[engine]
		if !ok {
			t.Fatalf("%s has no image pinned for its test server", engine)
		}
		want := read(variable, engine)
		if !strings.Contains(want, "@sha256:") {
			t.Fatalf("%s reads %q, not an image named by digest", variable, want)
		}
		if got := read("REHEARSAL_SERVER_IMAGE", engine); got != want {
			t.Errorf("%s's rehearsal server runs %q, and its test server %q", engine, got, want)
		}
	}
	if got := read("REHEARSAL_SERVER_IMAGE", "sqlite"); got != "" {
		t.Errorf("sqlite is given a server image: %q", got)
	}
}

func TestAStartedServerIsReachedOnLoopbackAndByName(t *testing.T) {
	d := &recorder{answers: map[string]string{"port " + serverName: "127.0.0.1:49153\n"}}
	answered := ""
	adminURL, inside, err := startServer(t.Context(), d.run, func(_ context.Context, u string) error {
		answered = u
		return nil
	}, "postgres", "postgres:16")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(adminURL, "postgres://postgres:") || !strings.HasSuffix(adminURL, "@127.0.0.1:49153/postgres?sslmode=disable") {
		t.Errorf("the server is reached at %q", adminURL)
	}
	if answered != adminURL {
		t.Errorf("readiness was asked of %q, not %q", answered, adminURL)
	}
	if inside != serverName+":5432" {
		t.Errorf("a container reaches the server at %q", inside)
	}
	if d.removed() {
		t.Error("a server that answered was removed")
	}
	at := d.index("run", "-d")
	if at < 0 || len(d.envs[at]) != 1 || !strings.HasPrefix(d.envs[at][0], "POSTGRES_PASSWORD=") {
		t.Fatalf("the password does not reach docker through its environment: %v", d.envs)
	}
	password := strings.TrimPrefix(d.envs[at][0], "POSTGRES_PASSWORD=")
	for _, c := range d.calls {
		if strings.Contains(strings.Join(c, " "), password) {
			t.Errorf("an argument carries the password: %v", c)
		}
	}
	if d.index("network", "create") < 0 || d.index("network", "create") > at {
		t.Errorf("the server started before its network was made: %v", d.calls)
	}
}

func TestAServerThatFailsIsRemovedWithItsVolume(t *testing.T) {
	never := func(context.Context, string) error { return errors.New("connection refused") }
	for what, c := range map[string]struct {
		failing map[string]bool
		ready   ready
		ctx     func() context.Context
	}{
		"docker run failing":  {failing: map[string]bool{"run -d": true}, ready: never},
		"docker port failing": {failing: map[string]bool{"port " + serverName: true}, ready: never},
		"never answering":     {ready: never, ctx: func() context.Context { ctx, cancel := context.WithCancel(t.Context()); cancel(); return ctx }},
	} {
		d := &recorder{failing: c.failing, answers: map[string]string{"port " + serverName: "127.0.0.1:49153\n"}}
		ctx := t.Context()
		if c.ctx != nil {
			ctx = c.ctx()
		}
		if _, _, err := startServer(ctx, d.run, c.ready, "mysql", "mysql:8.4"); err == nil {
			t.Errorf("%s: the server was reported started", what)
		}
		if !d.removed() {
			t.Errorf("%s: the server and its volume were left behind: %v", what, d.calls)
		}
	}
}

func TestACleanRemovesTheServerBeforeItsNetwork(t *testing.T) {
	// The cleanup runs on pass, fail or interrupt, and a network with a
	// container on it is not removed.
	d := &recorder{}
	r := &run{engine: "mariadb", own: true, docker: d.run}
	r.clean(t.Context())
	if !d.removed() {
		t.Fatalf("the server and its volume were left behind: %v", d.calls)
	}
	if net := d.index("network", "rm", network); net < d.index("rm", "-f", "-v", serverName) {
		t.Errorf("the network was removed before the server: %v", d.calls)
	}
}
