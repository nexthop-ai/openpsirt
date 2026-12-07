// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// The server a rehearsal starts for a server engine, and the volume holding
// its data. Neither is a name `make engines-up` or the demo uses.
const (
	serverName   = "openpsirt-rehearsal-db"
	serverVolume = "openpsirt-rehearsal-db"
)

// serverWait is how long a started server has to accept a connection. MySQL
// initializing its data directory takes the longest.
const serverWait = 5 * time.Minute

// bufferPool is the InnoDB buffer pool of a MySQL or MariaDB server. At the
// images' 128 MB default, with commits durable, a release's demo scan did not
// finish in two hours; with 2 GB and commits relaxed every run took 9 to 18
// minutes.
const bufferPool = "2G"

// engineServer is how one engine's image is run as a rehearsal's server.
type engineServer struct {
	scheme   string   // the URL scheme the database package reads
	user     string   // the administrator the image creates
	adminEnv string   // the image's variable holding that administrator's password
	adminDB  string   // a database the image creates, for creating the rehearsal's
	query    string   // the URL's query
	port     string   // the port the server listens on inside its container
	dataDir  string   // where the image keeps its data
	flags    []string // the server's own command line
}

// Commits are relaxed on every engine: the server is thrown away when the run
// ends, and a crash is answered by running the rehearsal again. The data is on
// a volume, on disk: a release's demo seed outgrows the memory a test
// server's directory is capped at.
var engineServers = map[string]engineServer{
	"postgres": {
		scheme: "postgres", user: "postgres", adminEnv: "POSTGRES_PASSWORD", adminDB: "postgres",
		query: "sslmode=disable", port: "5432", dataDir: "/var/lib/postgresql/data",
		flags: []string{"-c", "fsync=off", "-c", "synchronous_commit=off", "-c", "full_page_writes=off"},
	},
	"mysql": {
		scheme: "mysql", user: "root", adminEnv: "MYSQL_ROOT_PASSWORD", adminDB: "mysql",
		port: "3306", dataDir: "/var/lib/mysql",
		flags: append(innodbRelaxed(), "--mysqlx=OFF", "--performance-schema=OFF"),
	},
	"mariadb": {
		scheme: "mariadb", user: "root", adminEnv: "MARIADB_ROOT_PASSWORD", adminDB: "mysql",
		port: "3306", dataDir: "/var/lib/mysql",
		flags: innodbRelaxed(),
	},
}

// innodbRelaxed is what MySQL and MariaDB share: no flush or doublewrite per
// commit, no binary log, and a sized buffer pool.
func innodbRelaxed() []string {
	return []string{"--innodb-flush-log-at-trx-commit=0", "--innodb-doublewrite=0",
		"--sync-binlog=0", "--skip-log-bin", "--innodb-buffer-pool-size=" + bufferPool}
}

// serverArgs is the docker command starting an engine's server from the image
// given. The server joins the rehearsal's network, where a container reaches
// it by name, and publishes its port on loopback at a port docker picks, where
// this process reaches it. The password is named without a value, so docker
// reads it from its environment.
func serverArgs(engine, image string) ([]string, error) {
	s, ok := engineServers[engine]
	if !ok {
		return nil, fmt.Errorf("%s runs on no server", engine)
	}
	if image == "" {
		return nil, fmt.Errorf("no image for a %s server", engine)
	}
	args := []string{"run", "-d", "--name", serverName, "--network", network,
		"--publish", "127.0.0.1::" + s.port,
		"--mount", "type=volume,src=" + serverVolume + ",dst=" + s.dataDir,
		"-e", s.adminEnv,
		image}
	return append(args, s.flags...), nil
}

// ready reports whether a server answers at a URL.
type ready func(ctx context.Context, adminURL string) error

func connects(ctx context.Context, adminURL string) error {
	db, err := connect(ctx, adminURL)
	if err != nil {
		return err
	}
	return db.Close()
}

// startServer starts an engine's server from the image given and waits for it
// to answer. It answers the server's administrator URL, as this process
// reaches it, and the address a container on the rehearsal's network reaches
// it at. A server that fails to start or answer is removed with its volume.
func startServer(ctx context.Context, run docker, answers ready, engine, image string) (adminURL, inside string, err error) {
	s, ok := engineServers[engine]
	if !ok {
		return "", "", fmt.Errorf("%s runs on no server", engine)
	}
	args, err := serverArgs(engine, image)
	if err != nil {
		return "", "", err
	}
	if err := ensureNetwork(ctx, run); err != nil {
		return "", "", err
	}
	password, err := secret()
	if err != nil {
		return "", "", err
	}
	defer func() {
		if err != nil {
			removeServer(context.WithoutCancel(ctx), run)
		}
	}()
	if _, err = run(ctx, []string{s.adminEnv + "=" + password}, args...); err != nil {
		return "", "", err
	}
	out, err := run(ctx, nil, "port", serverName, s.port+"/tcp")
	if err != nil {
		return "", "", err
	}
	published := loopbackPort(out)
	if published == "" {
		return "", "", fmt.Errorf("%s does not say where its port %s is published: %q", serverName, s.port, out)
	}
	u := url.URL{Scheme: s.scheme, User: url.UserPassword(s.user, password),
		Host: net.JoinHostPort("127.0.0.1", published), Path: "/" + s.adminDB, RawQuery: s.query}
	adminURL = u.String()
	if err = waitFor(ctx, answers, adminURL, serverWait); err != nil {
		return "", "", fmt.Errorf("the %s server: %w; 'docker logs %s' says why", engine, err, serverName)
	}
	return adminURL, net.JoinHostPort(serverName, s.port), nil
}

// waitFor asks until a server answers or the time given passes, and answers
// the last refusal.
func waitFor(ctx context.Context, answers ready, adminURL string, within time.Duration) error {
	deadline := time.Now().Add(within)
	for {
		err := answers(ctx, adminURL)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no answer in %s: %w", within, err)
		}
		if err := pause(ctx, time.Second); err != nil {
			return err
		}
	}
}

// removeServer removes the rehearsal's server and its volume, whichever run
// made them. Either already gone is no error.
func removeServer(ctx context.Context, run docker) {
	_, _ = run(ctx, nil, "rm", "-f", "-v", serverName)
	_, _ = run(ctx, nil, "volume", "rm", "-f", serverVolume)
}

// loopbackPort reads `docker port` for the host port published on IPv4
// loopback, as "49153" from "127.0.0.1:49153".
func loopbackPort(out string) string {
	for _, line := range strings.Split(out, "\n") {
		host, p, err := net.SplitHostPort(strings.TrimSpace(line))
		if err == nil && host == "127.0.0.1" {
			return p
		}
	}
	return ""
}

// ensureNetwork makes the rehearsal's network. The network is the release
// demo's, made here first so a server can join it before the release's
// container starts. Every release's demo leaves a network that already exists
// alone.
func ensureNetwork(ctx context.Context, run docker) error {
	_, err := run(ctx, nil, "network", "create", "--subnet", subnet, network)
	if err == nil {
		return nil
	}
	if _, exists := run(ctx, nil, "network", "inspect", network); exists != nil {
		return err
	}
	return nil
}

// secret is a password for one run's server, which only this process and
// the containers it starts are told.
func secret() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", errors.Join(errors.New("a password for the server"), err)
	}
	return hex.EncodeToString(b), nil
}
