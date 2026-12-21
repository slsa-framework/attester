// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"

	"github.com/slsa-framework/attester/attest"
	"github.com/slsa-framework/attester/internal/gcb"
)

const (
	testImageDigest = "2c85d89c67c1b91e80cc163e7080901255864c130176ebc61bfbbd0275e03f27"
	testImageRef    = "us-central1-docker.pkg.dev/acme/images/widgets@sha256:" + testImageDigest
)

func TestImageRefs(t *testing.T) {
	t.Parallel()
	refs, err := imageRefs(testImageRef)
	if err != nil || len(refs) != 1 || refs[0] != testImageRef {
		t.Fatalf("refs = %v, %v", refs, err)
	}

	// A file holds one image per line, as a build step leaves them.
	path := filepath.Join(t.TempDir(), "image-ref")
	if err := os.WriteFile(path, []byte(testImageRef+"\n\n  "+testImageRef+"  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	refs, err = imageRefs("@" + path)
	if err != nil || len(refs) != 2 || refs[1] != testImageRef {
		t.Fatalf("refs from file = %v, %v", refs, err)
	}

	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := imageRefs("@" + empty); err == nil {
		t.Error("expected an error for a file naming no image")
	}
	if _, err := imageRefs("@" + filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("expected an error for a missing file")
	}
}

// A watched build is attested over the images it reports and the ones named,
// with the declared dependencies after its source.
func TestCloudBuildOptions(t *testing.T) {
	t.Parallel()
	client, err := gcb.NewWithHTTPClient("gcb://acme-builds/us-central1/b-123", http.DefaultClient, "")
	if err != nil {
		t.Fatal(err)
	}
	watched := &gcb.Watched{Build: &gcb.Build{
		Status: "SUCCESS",
		Substitutions: map[string]string{
			"REPO_FULL_NAME": "acme/widgets", "COMMIT_SHA": "0123456789abcdef0123456789abcdef01234567", "TAG_NAME": "v1.2.3",
		},
		Results: &gcb.Results{Images: []*gcb.BuiltImage{
			{Name: "us-central1-docker.pkg.dev/acme/images/declared:v1.2.3", Digest: "sha256:" + testImageDigest},
		}},
	}}
	dependency := &intoto.ResourceDescriptor{Name: "base", Digest: map[string]string{"sha256": testImageDigest}}

	optFns, err := cloudBuildOptions(client, watched, []string{testImageRef}, []*intoto.ResourceDescriptor{dependency})
	if err != nil {
		t.Fatal(err)
	}
	opts := &attest.Options{}
	for _, fn := range optFns {
		if err := fn(opts); err != nil {
			t.Fatal(err)
		}
	}
	if len(opts.Subjects) != 2 ||
		opts.Subjects[0].GetName() != "us-central1-docker.pkg.dev/acme/images/declared" ||
		opts.Subjects[1].GetName() != "us-central1-docker.pkg.dev/acme/images/widgets" {
		t.Fatalf("subjects = %v, want the declared image then the named one", opts.Subjects)
	}

	// An image without a digest does not say what was built.
	if _, err := cloudBuildOptions(client, watched, []string{"us-central1-docker.pkg.dev/acme/images/widgets:v1.2.3"}, nil); err == nil {
		t.Error("expected an error for an image named by tag")
	}
}
