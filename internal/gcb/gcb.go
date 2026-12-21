// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

// Package gcb watches Google Cloud Build builds and renders them as SLSA
// build provenance.
package gcb

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/oauth2/google"
)

// Environment variables Cloud Build sets in every step.
const (
	envProject  = "PROJECT_ID"
	envLocation = "LOCATION"
	envBuildID  = "BUILD_ID"
)

const (
	// SpecScheme prefixes a build spec.
	SpecScheme = "gcb://"

	// locationGlobal is the location of a build that names none.
	locationGlobal = "global"

	// apiBase is the Cloud Build API. It is also what names a build, a
	// trigger and the service in the provenance.
	apiBase = "https://cloudbuild.googleapis.com/v1"

	// scopeCloudPlatform is the OAuth scope the API is read with.
	scopeCloudPlatform = "https://www.googleapis.com/auth/cloud-platform"
)

// Client watches one Cloud Build build.
type Client struct {
	Project  string
	Location string
	BuildID  string

	http    *http.Client
	baseURL string
}

// New returns a Client for the build identified by a
// gcb://project/location/buildID spec (gcb://project/buildID for a build in
// the global location). The Cloud Build API is called with the application
// default credentials: in Cloud Build, the build's service account.
func New(ctx context.Context, spec string) (*Client, error) {
	project, location, buildID, err := ParseSpec(spec)
	if err != nil {
		return nil, err
	}
	httpClient, err := google.DefaultClient(ctx, scopeCloudPlatform)
	if err != nil {
		return nil, fmt.Errorf("getting google credentials: %w", err)
	}
	return &Client{Project: project, Location: location, BuildID: buildID, http: httpClient, baseURL: apiBase}, nil
}

// NewWithHTTPClient returns a Client that reaches the API at baseURL with the
// given HTTP client (for tests).
func NewWithHTTPClient(spec string, httpClient *http.Client, baseURL string) (*Client, error) {
	project, location, buildID, err := ParseSpec(spec)
	if err != nil {
		return nil, err
	}
	return &Client{Project: project, Location: location, BuildID: buildID, http: httpClient, baseURL: baseURL}, nil
}

// IsSpec reports whether spec names a Cloud Build build.
func IsSpec(spec string) bool {
	return strings.HasPrefix(spec, SpecScheme)
}

// ParseSpec parses a gcb://project/location/buildID build spec. The location
// may be left out for a build in the global location.
func ParseSpec(spec string) (project, location, buildID string, err error) {
	invalid := fmt.Errorf("invalid build spec %q: want gcb://project/location/buildID", spec)
	rest, ok := strings.CutPrefix(spec, SpecScheme)
	if !ok {
		return "", "", "", invalid
	}
	parts := strings.Split(rest, "/")
	switch len(parts) {
	case 2:
		project, location, buildID = parts[0], locationGlobal, parts[1]
	case 3:
		project, location, buildID = parts[0], parts[1], parts[2]
	default:
		return "", "", "", invalid
	}
	if project == "" || location == "" || buildID == "" {
		return "", "", "", invalid
	}
	return project, location, buildID, nil
}

// SpecFromEnvironment derives the current build's spec from the environment
// Cloud Build sets in a step, or "" when not running in Cloud Build.
func SpecFromEnvironment() string {
	project, buildID := os.Getenv(envProject), os.Getenv(envBuildID)
	if project == "" || buildID == "" {
		return ""
	}
	location := os.Getenv(envLocation)
	if location == "" {
		location = locationGlobal
	}
	return SpecScheme + project + "/" + location + "/" + buildID
}

// sameBuild reports whether this process is a step of the build the client is
// watching.
func (c *Client) sameBuild() bool {
	return os.Getenv(envBuildID) == c.BuildID && os.Getenv(envProject) == c.Project
}

// resourceName is the build's name in the API.
func (c *Client) resourceName() string {
	return fmt.Sprintf("projects/%s/locations/%s/builds/%s",
		url.PathEscape(c.Project), url.PathEscape(c.Location), url.PathEscape(c.BuildID))
}

// Build is what the watcher reads of a Cloud Build build: the subset of the
// API's Build resource the provenance is made of.
type Build struct {
	ID               string            `json:"id"`
	Status           string            `json:"status"`
	StartTime        *time.Time        `json:"startTime"`
	FinishTime       *time.Time        `json:"finishTime"`
	BuildTriggerID   string            `json:"buildTriggerId"`
	ServiceAccount   string            `json:"serviceAccount"`
	Substitutions    map[string]string `json:"substitutions"`
	Steps            []*Step           `json:"steps"`
	Results          *Results          `json:"results"`
	Source           *Source           `json:"source"`
	SourceProvenance *SourceProvenance `json:"sourceProvenance"`
}

// Step is one step of a build.
type Step struct {
	// ID is the step's id in the build's configuration, empty when it
	// declares none.
	ID string `json:"id"`
	// Name is the container image the step runs.
	Name   string `json:"name"`
	Status string `json:"status"`
}

// Results is what the build reports to have produced.
type Results struct {
	Images []*BuiltImage `json:"images"`
}

// BuiltImage is an image the build declared in its configuration and Cloud
// Build pushed.
type BuiltImage struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

// Source is where the build's source came from, as it was asked for.
type Source struct {
	GitSource *GitSource `json:"gitSource"`
}

// SourceProvenance is where the build's source came from, as resolved.
type SourceProvenance struct {
	ResolvedGitSource *GitSource `json:"resolvedGitSource"`
}

// GitSource is a git repository at a revision.
type GitSource struct {
	URL      string `json:"url"`
	Revision string `json:"revision"`
}

// maxBuildBytes bounds the response read from the API.
const maxBuildBytes = 8 << 20

// Get fetches the build's current state.
func (c *Client) Get(ctx context.Context) (*Build, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/"+c.resourceName(), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("building request: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching build: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // nothing to do about a failed close of a read body
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBuildBytes))
	if err != nil {
		return nil, fmt.Errorf("reading build: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching build %s: the API answered %s", c.resourceName(), resp.Status)
	}
	build := &Build{}
	if err := json.Unmarshal(body, build); err != nil {
		return nil, fmt.Errorf("parsing build: %w", err)
	}
	return build, nil
}
