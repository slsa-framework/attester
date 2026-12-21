// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package gcb

import (
	"encoding/hex"
	"fmt"
	"strings"

	intoto "github.com/in-toto/attestation/go/v1"
)

// algoSHA256 is the digest algorithm of an image.
const algoSHA256 = "sha256"

// Images returns the images the build reports as subjects: the ones its
// configuration declares in "images", which Cloud Build pushes itself once
// the steps are done. An image a step pushed is not among them; name it with
// ImageSubject.
func Images(build *Build) ([]*intoto.ResourceDescriptor, error) {
	if build.Results == nil {
		return nil, nil
	}
	subjects := make([]*intoto.ResourceDescriptor, 0, len(build.Results.Images))
	for _, img := range build.Results.Images {
		subject, err := ImageSubject(img.Name + "@" + img.Digest)
		if err != nil {
			return nil, fmt.Errorf("reading the build's images: %w", err)
		}
		subjects = append(subjects, subject)
	}
	return subjects, nil
}

// ImageSubject reads an image reference with its digest
// (registry/repository[:tag]@sha256:<hex>) as a subject: the repository as
// its name, without the tag, and the digest. A reference without a digest is
// refused: a tag does not say which image was built.
func ImageSubject(ref string) (*intoto.ResourceDescriptor, error) {
	ref = strings.TrimSpace(ref)
	name, digest, ok := strings.Cut(ref, "@")
	if !ok || name == "" {
		return nil, fmt.Errorf("invalid image %q: want repository@sha256:<hex>", ref)
	}
	algo, value, ok := strings.Cut(digest, ":")
	if !ok || algo != algoSHA256 {
		return nil, fmt.Errorf("invalid image %q: the digest must be sha256:<hex>", ref)
	}
	value = strings.ToLower(value)
	if raw, err := hex.DecodeString(value); err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("invalid image %q: the digest is not a sha256", ref)
	}
	// The tag is not part of the name: it is the last colon after the last
	// slash, so a registry's port is left alone.
	if slash, colon := strings.LastIndex(name, "/"), strings.LastIndex(name, ":"); colon > slash {
		name = name[:colon]
	}
	return &intoto.ResourceDescriptor{
		Name:   name,
		Digest: map[string]string{algoSHA256: value},
	}, nil
}
