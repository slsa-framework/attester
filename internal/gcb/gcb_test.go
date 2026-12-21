// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package gcb

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testSpec    = "gcb://acme-builds/us-central1/b-123"
	testCommit  = "0123456789abcdef0123456789abcdef01234567"
	testDigest  = "2c85d89c67c1b91e80cc163e7080901255864c130176ebc61bfbbd0275e03f27"
	testImage   = "us-central1-docker.pkg.dev/acme/images/widgets"
	testTrigger = "t-456"
	stepBuild   = "build"
	stepAttest  = "attest"
	stepDeploy  = "deploy"
)

// triggeredBuild is a build a GitHub trigger started on a tag: it built and
// pushed an image in a step, is attesting, and has a deploy still to run.
func triggeredBuild() *Build {
	started := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	return &Build{
		ID: "b-123", Status: statusWorking, StartTime: &started,
		BuildTriggerID: testTrigger,
		ServiceAccount: "projects/acme-builds/serviceAccounts/builder@acme-builds.iam.gserviceaccount.com",
		Substitutions: map[string]string{
			subRepoFullName: "acme/widgets", subCommitSHA: testCommit, subTagName: "v1.2.3",
			subRefName: "v1.2.3", subTriggerName: "widgets-release",
			"_REGISTRY": "us-central1-docker.pkg.dev/acme/images", "SHORT_SHA": "0123456",
		},
		Steps: []*Step{
			{ID: stepBuild, Name: "gcr.io/acme/go-builder", Status: statusSuccess},
			{ID: stepAttest, Name: "gcr.io/acme/attester", Status: statusWorking},
			{ID: stepDeploy, Name: "gcr.io/cloud-sdk", Status: statusQueued},
		},
	}
}

// serve answers the builds API with each of the states in turn, repeating
// the last, and counts the calls.
func serve(t *testing.T, states ...*Build) (*Client, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/projects/acme-builds/locations/us-central1/builds/b-123" {
			http.NotFound(w, r)
			return
		}
		i := int(calls.Add(1)) - 1
		if i >= len(states) {
			i = len(states) - 1
		}
		if err := json.NewEncoder(w).Encode(states[i]); err != nil {
			t.Errorf("writing the build: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	client, err := NewWithHTTPClient(testSpec, srv.Client(), srv.URL)
	must.NoError(t, err)
	return client, calls
}

func fast(opts WatchOptions) WatchOptions {
	opts.PollInterval = time.Millisecond
	return opts
}

func TestParseSpec(t *testing.T) {
	t.Parallel()
	project, location, id, err := ParseSpec(testSpec)
	must.NoError(t, err)
	must.Equal(t, []string{"acme-builds", "us-central1", "b-123"}, []string{project, location, id})

	// A build that names no location is in the global one.
	_, location, _, err = ParseSpec("gcb://acme-builds/b-123")
	must.NoError(t, err)
	must.Equal(t, locationGlobal, location)

	for _, bad := range []string{"github://acme/widgets/1", "gcb://acme-builds", "gcb://a/b/c/d", "gcb:///us/b", "gcb://a//b"} {
		_, _, _, err := ParseSpec(bad)
		must.Error(t, err, bad)
	}
	must.True(t, IsSpec(testSpec))
	must.False(t, IsSpec("github://acme/widgets/1"))
}

func TestSpecFromEnvironment(t *testing.T) {
	t.Setenv(envProject, "")
	t.Setenv(envBuildID, "")
	must.Empty(t, SpecFromEnvironment())

	t.Setenv(envProject, "acme-builds")
	t.Setenv(envBuildID, "b-123")
	t.Setenv(envLocation, "")
	must.Equal(t, "gcb://acme-builds/global/b-123", SpecFromEnvironment())
	t.Setenv(envLocation, "us-central1")
	must.Equal(t, testSpec, SpecFromEnvironment())
}

// From outside, the watcher waits for the whole build and attests every step.
func TestWaitForTheBuild(t *testing.T) {
	t.Setenv(envBuildID, "")
	running := triggeredBuild()
	done := triggeredBuild()
	done.Status = statusSuccess
	finishedAt := done.StartTime.Add(5 * time.Minute)
	done.FinishTime = &finishedAt
	for _, s := range done.Steps {
		s.Status = statusSuccess
	}
	client, calls := serve(t, running, running, done)

	watched, err := client.Wait(context.Background(), fast(WatchOptions{}))
	must.NoError(t, err)
	must.Equal(t, int32(3), calls.Load())
	must.False(t, watched.Shared)
	must.Len(t, watched.Steps, 3)
	must.Equal(t, statusSuccess, watched.Build.Status)
}

func TestWaitRefusesAFailedBuild(t *testing.T) {
	t.Setenv(envBuildID, "")
	failed := triggeredBuild()
	failed.Status = "FAILURE"
	failed.Steps[0].Status = "FAILURE"
	failed.Steps[1].Status = statusSuccess
	failed.Steps[2].Status = statusSuccess
	client, _ := serve(t, failed)
	_, err := client.Wait(context.Background(), fast(WatchOptions{}))
	must.ErrorContains(t, err, "build (FAILURE) did not succeed")
}

func TestWaitTimesOut(t *testing.T) {
	t.Setenv(envBuildID, "")
	client, _ := serve(t, triggeredBuild())
	_, err := client.Wait(context.Background(), fast(WatchOptions{Timeout: 5 * time.Millisecond}))
	must.ErrorContains(t, err, "timed out")
}

// A watcher that is a step of the build shares its signing identity with
// every other step, and refuses unless told to accept that.
func TestWaitRefusesItsOwnBuild(t *testing.T) {
	t.Setenv(envProject, "acme-builds")
	t.Setenv(envBuildID, "b-123")
	client, calls := serve(t, triggeredBuild())
	_, err := client.Wait(context.Background(), fast(WatchOptions{}))
	must.ErrorIs(t, err, errSharedBuild)
	must.Zero(t, calls.Load(), "the build is not read before refusing")

	// Another build of the same project is not its own.
	t.Setenv(envBuildID, "b-999")
	done := triggeredBuild()
	done.Status = statusSuccess
	for _, s := range done.Steps {
		s.Status = statusSuccess
	}
	client, _ = serve(t, done)
	_, err = client.Wait(context.Background(), fast(WatchOptions{}))
	must.NoError(t, err)
}

// Allowed to, it attests the steps that finished before it, without waiting
// for a build that cannot finish while it runs.
func TestWaitInsideTheBuild(t *testing.T) {
	t.Setenv(envProject, "acme-builds")
	t.Setenv(envBuildID, "b-123")
	client, calls := serve(t, triggeredBuild())
	watched, err := client.Wait(context.Background(), fast(WatchOptions{AllowSharedBuild: true}))
	must.NoError(t, err)
	must.Equal(t, int32(1), calls.Load())
	must.True(t, watched.Shared)
	must.Len(t, watched.Steps, 1)
	must.Equal(t, stepBuild, watched.Steps[0].ID)

	// Nothing finished yet is nothing to attest.
	fresh := triggeredBuild()
	fresh.Steps[0].Status = statusQueued
	client, _ = serve(t, fresh)
	_, err = client.Wait(context.Background(), fast(WatchOptions{AllowSharedBuild: true}))
	must.ErrorContains(t, err, "nothing to attest")
}

// Named steps are waited for one by one, and each must have succeeded.
func TestWaitForNamedSteps(t *testing.T) {
	t.Setenv(envProject, "acme-builds")
	t.Setenv(envBuildID, "b-123")
	building := triggeredBuild()
	building.Steps[0].Status = statusWorking
	client, calls := serve(t, building, triggeredBuild())
	watched, err := client.Wait(context.Background(), fast(WatchOptions{AllowSharedBuild: true, Steps: []string{stepBuild}}))
	must.NoError(t, err)
	must.Equal(t, int32(2), calls.Load())
	must.Len(t, watched.Steps, 1)

	client, _ = serve(t, triggeredBuild())
	_, err = client.Wait(context.Background(), fast(WatchOptions{AllowSharedBuild: true, Steps: []string{"missing"}}))
	must.ErrorContains(t, err, `no step with id "missing"`)

	failed := triggeredBuild()
	failed.Steps[0].Status = "FAILURE"
	client, _ = serve(t, failed)
	_, err = client.Wait(context.Background(), fast(WatchOptions{AllowSharedBuild: true, Steps: []string{stepBuild}}))
	must.ErrorContains(t, err, "build (FAILURE) did not succeed")
}

func TestGetReportsAnAPIError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	client, err := NewWithHTTPClient(testSpec, srv.Client(), srv.URL)
	must.NoError(t, err)
	_, err = client.Get(context.Background())
	must.ErrorContains(t, err, "403")
}

func TestPredicate(t *testing.T) {
	t.Parallel()
	client, err := NewWithHTTPClient(testSpec, http.DefaultClient, "")
	must.NoError(t, err)
	build := triggeredBuild()
	pred, err := client.Predicate(&Watched{Build: build, Steps: build.Steps[:1], Shared: true})
	must.NoError(t, err)

	def := pred.GetBuildDefinition()
	must.Equal(t, BuildType, def.GetBuildType())
	external := def.GetExternalParameters().AsMap()
	must.Equal(t, "https://github.com/acme/widgets", external["repository"])
	must.Equal(t, "refs/tags/v1.2.3", external["ref"])
	must.Equal(t, map[string]any{"id": testTrigger, "name": "widgets-release"}, external["trigger"])
	// Only what the caller defines: Cloud Build's own substitutions are not
	// parameters.
	must.Equal(t, map[string]any{"_REGISTRY": "us-central1-docker.pkg.dev/acme/images"}, external["substitutions"])

	internal := def.GetInternalParameters().AsMap()
	must.Equal(t, "acme-builds", internal["project"])
	must.Equal(t, "us-central1", internal["location"])
	must.Equal(t, build.ServiceAccount, internal["serviceAccount"])
	must.Equal(t, []any{map[string]any{"id": stepBuild, "image": "gcr.io/acme/go-builder"}}, internal["steps"])

	must.Len(t, def.GetResolvedDependencies(), 1)
	source := def.GetResolvedDependencies()[0]
	must.Equal(t, "git+https://github.com/acme/widgets@refs/tags/v1.2.3", source.GetUri())
	must.Equal(t, map[string]string{"gitCommit": testCommit}, source.GetDigest())

	run := pred.GetRunDetails()
	must.Equal(t, apiBase+"/projects/acme-builds/locations/us-central1/triggers/"+testTrigger, run.GetBuilder().GetId())
	must.Equal(t, apiBase+"/projects/acme-builds/locations/us-central1/builds/b-123", run.GetMetadata().GetInvocationId())
	must.True(t, run.GetMetadata().GetStartedOn().AsTime().Equal(*build.StartTime))
	must.Nil(t, run.GetMetadata().GetFinishedOn(), "a build still running has not finished")
}

func TestPredicateSources(t *testing.T) {
	t.Parallel()
	client, err := NewWithHTTPClient(testSpec, http.DefaultClient, "")
	must.NoError(t, err)

	// A git source names its repository and, resolved, its commit; with no
	// ref known the ref is the commit and the builder is the service.
	git := &Build{
		Status: statusSuccess,
		SourceProvenance: &SourceProvenance{ResolvedGitSource: &GitSource{
			URL: "https://gitlab.com/acme/widgets.git", Revision: testCommit,
		}},
	}
	pred, err := client.Predicate(&Watched{Build: git})
	must.NoError(t, err)
	external := pred.GetBuildDefinition().GetExternalParameters().AsMap()
	must.Equal(t, "https://gitlab.com/acme/widgets", external["repository"])
	must.Equal(t, testCommit, external["ref"])
	must.NotContains(t, external, "trigger")
	must.NotContains(t, external, "substitutions")
	must.Equal(t, apiBase+"/projects/acme-builds/locations/us-central1", pred.GetRunDetails().GetBuilder().GetId())

	// A branch build.
	branch := triggeredBuild()
	delete(branch.Substitutions, subTagName)
	branch.Substitutions[subBranchName] = "main"
	pred, err = client.Predicate(&Watched{Build: branch})
	must.NoError(t, err)
	must.Equal(t, "refs/heads/main", pred.GetBuildDefinition().GetExternalParameters().AsMap()["ref"])

	// A revision that is a name is not a commit, and a build of an upload
	// says nothing of where it came from: neither can be attested.
	named := &Build{Source: &Source{GitSource: &GitSource{URL: "https://gitlab.com/acme/widgets", Revision: "main"}}}
	_, err = client.Predicate(&Watched{Build: named})
	must.ErrorContains(t, err, "which repository and commit")
	_, err = client.Predicate(&Watched{Build: &Build{Status: statusSuccess}})
	must.ErrorContains(t, err, "which repository and commit")
}

func TestImages(t *testing.T) {
	t.Parallel()
	subjects, err := Images(&Build{})
	must.NoError(t, err)
	must.Empty(t, subjects)

	subjects, err = Images(&Build{Results: &Results{Images: []*BuiltImage{
		{Name: testImage + ":v1.2.3", Digest: "sha256:" + testDigest},
	}}})
	must.NoError(t, err)
	must.Len(t, subjects, 1)
	must.Equal(t, testImage, subjects[0].GetName())
	must.Equal(t, map[string]string{"sha256": testDigest}, subjects[0].GetDigest())

	_, err = Images(&Build{Results: &Results{Images: []*BuiltImage{{Name: testImage, Digest: "nope"}}}})
	must.Error(t, err)
}

func TestImageSubject(t *testing.T) {
	t.Parallel()
	for ref, name := range map[string]string{
		testImage + "@sha256:" + testDigest:                         testImage,
		testImage + ":v1.2.3@sha256:" + strings.ToUpper(testDigest): testImage,
		"localhost:5000/widgets@sha256:" + testDigest:               "localhost:5000/widgets",
		"localhost:5000/widgets:latest@sha256:" + testDigest + "\n": "localhost:5000/widgets",
	} {
		subject, err := ImageSubject(ref)
		must.NoError(t, err, ref)
		must.Equal(t, name, subject.GetName(), ref)
		must.Equal(t, map[string]string{"sha256": testDigest}, subject.GetDigest(), ref)
	}
	for _, bad := range []string{
		testImage, testImage + ":v1.2.3", "@sha256:" + testDigest, testImage + "@sha512:" + testDigest,
		testImage + "@sha256:abc", testImage + "@" + testDigest,
	} {
		_, err := ImageSubject(bad)
		must.Error(t, err, bad)
	}
}

// must holds the assertions of these tests: each fails the test at once.
var must assertions

type assertions struct{}

func (assertions) NoError(t *testing.T, err error, msg ...any) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v %v", err, msg)
	}
}

func (assertions) Error(t *testing.T, err error, msg ...any) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error %v", msg)
	}
}

func (assertions) ErrorContains(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want one containing %q", err, want)
	}
}

func (assertions) ErrorIs(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("error = %v, want %v", err, target)
	}
}

func (assertions) Equal(t *testing.T, want, got any, msg ...any) {
	t.Helper()
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("got %#v, want %#v %v", got, want, msg)
	}
}

func (assertions) True(t *testing.T, got bool, msg ...any) {
	t.Helper()
	if !got {
		t.Fatalf("expected true %v", msg)
	}
}

func (assertions) False(t *testing.T, got bool, msg ...any) {
	t.Helper()
	if got {
		t.Fatalf("expected false %v", msg)
	}
}

// Len checks the length of a slice.
func (assertions) Len(t *testing.T, got any, want int) {
	t.Helper()
	if n := reflect.ValueOf(got).Len(); n != want {
		t.Fatalf("length = %d, want %d: %#v", n, want, got)
	}
}

// Empty checks for a slice or a string of no length.
func (assertions) Empty(t *testing.T, got any) {
	t.Helper()
	if reflect.ValueOf(got).Len() != 0 {
		t.Fatalf("expected it empty: %#v", got)
	}
}

func (assertions) Zero(t *testing.T, got int32, msg ...any) {
	t.Helper()
	if got != 0 {
		t.Fatalf("got %d, want 0 %v", got, msg)
	}
}

func (assertions) Nil(t *testing.T, got any, msg ...any) {
	t.Helper()
	if got != nil && !reflect.ValueOf(got).IsNil() {
		t.Fatalf("expected nil, got %#v %v", got, msg)
	}
}

func (assertions) NotContains(t *testing.T, m map[string]any, key string) {
	t.Helper()
	if _, ok := m[key]; ok {
		t.Fatalf("unexpected %q in %#v", key, m)
	}
}
