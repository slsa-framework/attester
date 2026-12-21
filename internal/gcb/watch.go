// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package gcb

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
)

// Statuses the API reports for a build and for a step.
const (
	statusSuccess = "SUCCESS"
	statusWorking = "WORKING"
	statusQueued  = "QUEUED"
	statusPending = "PENDING"
)

// finished reports whether a build or step status is a final one.
func finished(status string) bool {
	switch status {
	case statusWorking, statusQueued, statusPending, "", "STATUS_UNKNOWN":
		return false
	default:
		return true
	}
}

// WatchOptions tune how a build is watched.
type WatchOptions struct {
	// Steps restricts watching to the steps with these ids. Empty means the
	// whole build; from inside the build, every step that has finished
	// when the watcher starts.
	Steps []string
	// Timeout is the maximum time to wait. Zero disables the timeout.
	Timeout time.Duration
	// PollInterval is how often the build is polled (default 15s).
	PollInterval time.Duration
	// AllowSharedBuild lets the watcher attest the build it is itself a
	// step of. See errSharedBuild for why that is refused by default.
	AllowSharedBuild bool
}

// errSharedBuild is why a watcher refuses to attest the build it runs in.
// Every step of a Cloud Build build runs as the build's one service account:
// any step, before or after the watcher's, can ask for the same identity
// token the attestation is signed with and sign a provenance of its own, and
// a step that ran earlier can replace the watcher in the shared workspace.
// What comes out is the build attesting itself. A watcher that runs in a
// build of its own, under a service account the watched build cannot use,
// has neither problem.
var errSharedBuild = errors.New(
	"the watcher is a step of the build it attests: every step shares the build's service account, " +
		"which signs the attestation; watch from a build of its own under another service account " +
		"(or pass --allow-shared-build to accept the risk)")

// Watched is a build as the watcher saw it when it stopped waiting.
type Watched struct {
	Build *Build
	// Steps are the steps that were waited for: every step of a build
	// watched whole, the ones named or already finished when the watcher
	// is a step of the build itself.
	Steps []*Step
	// Shared reports that the watcher ran as a step of the build.
	Shared bool
}

// Wait polls the watched build until what is watched has finished, and
// returns it. A build, or a watched step, that did not succeed is an error:
// nothing is attested of a failed build.
//
// A watcher that is a step of the build it watches cannot wait for the build:
// its own step is part of it. It waits for steps instead: the ones named, or
// those that had already finished when it started.
func (c *Client) Wait(ctx context.Context, opts WatchOptions) (*Watched, error) {
	interval := opts.PollInterval
	if interval == 0 {
		interval = 15 * time.Second
	}
	shared := c.sameBuild()
	if shared && !opts.AllowSharedBuild {
		return nil, errSharedBuild
	}
	if shared {
		slog.Warn("attesting the build the watcher runs in: the build attests itself")
	}

	var deadline time.Time
	if opts.Timeout > 0 {
		deadline = time.Now().Add(opts.Timeout)
	}
	for {
		build, err := c.Get(ctx)
		if err != nil {
			return nil, err
		}
		steps, done, err := watchedSteps(build, opts.Steps, shared)
		if err != nil {
			return nil, err
		}
		if done {
			if err := checkSucceeded(build, steps, shared || len(opts.Steps) > 0); err != nil {
				return nil, err
			}
			return &Watched{Build: build, Steps: steps, Shared: shared}, nil
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out after %s waiting for the build", opts.Timeout)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
	}
}

// watchedSteps returns the steps being waited for and whether the wait is
// over. Named steps are waited for one by one, and a name no step has is an
// error. With no names the whole build is waited for, except from inside it:
// there the steps already finished are the ones attested, and nothing is
// waited for.
func watchedSteps(build *Build, names []string, shared bool) (steps []*Step, done bool, err error) {
	if len(names) > 0 {
		done = true
		for _, name := range names {
			i := slices.IndexFunc(build.Steps, func(s *Step) bool { return s.ID == name })
			if i < 0 {
				return nil, false, fmt.Errorf("the build has no step with id %q", name)
			}
			steps = append(steps, build.Steps[i])
			if !finished(build.Steps[i].Status) {
				slog.Info("waiting for step", "step", name, "status", build.Steps[i].Status)
				done = false
			}
		}
		return steps, done, nil
	}
	if shared {
		for _, s := range build.Steps {
			if finished(s.Status) {
				steps = append(steps, s)
			}
		}
		if len(steps) == 0 {
			return nil, false, errors.New("no step of the build has finished: there is nothing to attest")
		}
		return steps, true, nil
	}
	if !finished(build.Status) {
		slog.Info("waiting for build", "build", build.ID, "status", build.Status)
		return nil, false, nil
	}
	return build.Steps, true, nil
}

// checkSucceeded refuses a build that did not succeed. When only steps were
// watched the build itself may still be running, so the steps are what is
// checked.
func checkSucceeded(build *Build, steps []*Step, stepsOnly bool) error {
	var failed []string
	for _, s := range steps {
		if s.Status != statusSuccess {
			failed = append(failed, fmt.Sprintf("%s (%s)", stepLabel(s), s.Status))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("not attesting: step(s) %s did not succeed", strings.Join(failed, ", "))
	}
	if !stepsOnly && build.Status != statusSuccess {
		return fmt.Errorf("not attesting: the build ended %s", build.Status)
	}
	return nil
}

// stepLabel names a step for people: its id, or its image when it has none.
func stepLabel(s *Step) string {
	if s.ID != "" {
		return s.ID
	}
	return s.Name
}
