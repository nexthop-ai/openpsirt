// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package docs_test

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// deployment is the word a measurement taken on somebody's own installation
// arrives with. Other people install OpenPSIRT on their own hardware, so a
// measurements document describes a run anybody can repeat, by its own
// parameters, and a real deployment's figures belong to the pull request.
var deployment = regexp.MustCompile(`(?i)\bproduction\b`)

// deploymentProblems names each line of a measurements document that describes
// a deployment.
func deploymentProblems(name, text string) []string {
	var problems []string
	for i, line := range strings.Split(text, "\n") {
		if deployment.MatchString(line) {
			problems = append(problems, fmt.Sprintf("%s:%d describes a deployment; describe a repeatable run by its own parameters: %s", name, i+1, strings.TrimSpace(line)))
		}
	}
	return problems
}

func TestMeasurementsDescribeRepeatableRuns(t *testing.T) {
	docs := documents(t, filepath.Join("..", "..", "design-docs", "*-measurements.md"))
	lines := 0
	for name, text := range docs {
		lines += strings.Count(text, "\n")
		for _, problem := range deploymentProblems(name, text) {
			t.Error(problem)
		}
	}
	if lines == 0 {
		t.Fatal("no lines of a measurements document were read, so this checked nothing")
	}
}

// A line naming a deployment is reported, whatever its capitals, and a run
// described by its parameters is not.
func TestALineDescribingADeploymentIsReported(t *testing.T) {
	const bad = "## Large shape\n\nThe read on Production, 49.4 s.\n"
	if problems := deploymentProblems("bad", bad); len(problems) != 1 || !strings.Contains(problems[0], "bad:3") {
		t.Errorf("a deployment's figure was not reported on its line: %v", problems)
	}
	const good = "## Large shape\n\nOne product of 22 builds, 7,927,920 findings, read in 941 ms.\n"
	if problems := deploymentProblems("good", good); len(problems) != 0 {
		t.Errorf("a repeatable run was reported: %v", problems)
	}
}
