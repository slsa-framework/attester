# How to attest a Google Cloud Build build

`slsa-attester watch` reads a [Cloud Build](https://cloud.google.com/build)
build from its API, waits for it and signs SLSA build provenance over the
images it built, as provenance of the
[Cloud Build watcher build type](buildtypes/watcher-gcb/v1.md).

```sh
slsa-attester watch gcb://PROJECT/LOCATION/BUILD_ID \
  --image us-central1-docker.pkg.dev/acme/images/widgets@sha256:… \
  -o widgets.provenance.json
```

A build in no particular location is `gcb://PROJECT/BUILD_ID`.

## What it needs

- **To read the build:** `cloudbuild.builds.get` on the build's project
  (role `roles/cloudbuild.builds.viewer`), held by the identity the attester
  runs as. It uses the application default credentials: in Cloud Build, the
  service account of the build it runs in.
- **To sign:** nothing to configure. In Google Cloud the attester signs
  keyless with sigstore, asking the metadata server for an identity token of
  the service account it runs as. The certificate names that account: issuer
  `https://accounts.google.com`, subject the account's email. Outside Google
  Cloud, sign with a key (`--signing-key`) or pass `--sign=false`.
- **A build of a git source:** one a trigger started, or one submitted with
  a git source. The provenance names the repository and commit the build
  reports; a build of uploaded source reports none and is refused.

## Getting the attester

A build that signs provenance should know what it runs. Download the
attester from its release and verify it against its own provenance before
running it: every release is attested by the attester itself, from a job
apart from the one that built it (see the README).

In Cloud Build that is two steps. The first downloads the binary and the
release's attestations; the second verifies one against the other and
fails the build when they do not match, so nothing unverified runs:

```yaml
substitutions:
  _ATTESTER_VERSION: v0.1.4   # the release to use; v0.1.4 is the first to watch Cloud Build

steps:
  - id: fetch-attester
    name: gcr.io/google.com/cloudsdktool/cloud-sdk:slim
    entrypoint: bash
    args:
      - -c
      - |
        set -e
        mkdir -p /workspace/.attester
        base="https://github.com/slsa-framework/attester/releases/download/${_ATTESTER_VERSION}"
        curl -fsSL -o /workspace/.attester/slsa-attester "$$base/slsa-attester-${_ATTESTER_VERSION}-linux-amd64"
        curl -fsSL -o /workspace/.attester/attestations.intoto.jsonl "$$base/attestations.intoto.jsonl"

  - id: verify-attester
    name: ghcr.io/policylabs/ampel@sha256:8f08c0bdb4c55f50586e1a0e58749c97ab7870be26879edf0efbf9d6202a653c # v1.5.0
    args:
      - verify
      - /workspace/.attester/slsa-attester
      - --attestation=/workspace/.attester/attestations.intoto.jsonl
      - --policy=git+https://github.com/policylabs/policies@1ece445d2c84e853017d042874abda9df993fd89#slsa/slsa-builder-id.json
      - --context=builderId:https://github.com/slsa-framework/attester/.github/workflows/release.yaml@refs/tags/${_ATTESTER_VERSION}
      - --signer=sigstore(regexp)::https://token\.actions\.githubusercontent\.com::https://github\.com/slsa-framework/actions/\.github/workflows/attest_actions\.yml@.*
```

The verification is done with [AMPEL](https://github.com/policylabs/ampel),
whose image runs as a step with no shell. It checks three things:

- the binary's digest is a subject of the release's provenance;
- the provenance names the attester's own release workflow, at the tag
  asked for, as its builder;
- the provenance is signed by the `slsa-framework/actions` workflow that
  attests the attester's releases.

Pin the image by digest and the policy by commit, as above, so that what
verifies the attester does not change under the build. The steps that
follow run `/workspace/.attester/slsa-attester` (after `chmod +x`): they
are reached only when the verification passed, so it must not be allowed
to fail (`allowFailure`).

The same check with the SLSA Verifier, where one is at hand, is the command
under *Installing* in the README.

## What is attested

- **Images the build declares.** A build configuration that lists its images
  under `images:` has Cloud Build push them and report their digests; the
  attester takes those as subjects.
- **Images a step pushed.** A step that pushes the image itself (`ko`,
  `docker push`, `crane`) leaves Cloud Build knowing nothing of it. Name it
  with `--image`, by digest: `--image repository@sha256:<hex>`, or
  `--image @file` for a file with one such reference per line, as most
  tools can write (`ko build --image-refs=file`). A reference with only a
  tag is refused: it does not say which image was built.

Only a build that succeeded is attested.

## From a build of its own (recommended)

Every step of a build runs as the build's one service account. Provenance is
worth what its signer is, so the attester belongs where the build it
describes cannot reach its identity: in a second build, under another
service account, started when the first one finishes. Cloud Build publishes
every build's status to the `cloud-builds` Pub/Sub topic, which a trigger
can listen to.

```yaml
# attest.cloudbuild.yaml, run as attester@PROJECT.iam.gserviceaccount.com
steps:
  # ... fetch-attester and verify-attester, as above ...

  - id: attest
    name: gcr.io/google.com/cloudsdktool/cloud-sdk:slim
    entrypoint: bash
    args:
      - -c
      - |
        set -e
        chmod +x /workspace/.attester/slsa-attester
        /workspace/.attester/slsa-attester watch \
          "gcb://$PROJECT_ID/$LOCATION/${_WATCHED_BUILD}" \
          --image "${_IMAGE}" -o /workspace/provenance.json
```

Here the attester waits for the whole build, records every step, and takes
the images the build declared without being told. The watched build never
holds the account that signs.

## From a step of the build itself

Simpler, and weaker: a last step of the build attests the steps before it.

```yaml
steps:
  - id: build
    name: golang
    entrypoint: bash
    args:
      - -c
      - |
        set -e
        go install github.com/google/ko@latest
        ko build ./cmd/widgets --bare --image-refs=/workspace/image-ref

  # ... fetch-attester and verify-attester, as above ...

  - id: provenance
    name: gcr.io/google.com/cloudsdktool/cloud-sdk:slim
    entrypoint: bash
    env:
      # Cloud Build's own names for the build, passed on so the attester
      # knows it is watching the build it runs in.
      - PROJECT_ID=$PROJECT_ID
      - LOCATION=$LOCATION
      - BUILD_ID=$BUILD_ID
    args:
      - -c
      - |
        set -e
        chmod +x /workspace/.attester/slsa-attester
        /workspace/.attester/slsa-attester watch --allow-shared-build \
          --watch-steps build \
          --image @/workspace/image-ref \
          -o /workspace/provenance.json
```

With no spec the attester watches the build it runs in. It cannot wait for
that build to finish, being part of it, so it waits for steps: the ones
named with `--watch-steps` (by their `id`), or with none named, the steps
that had already finished when it started. Each must have succeeded.

`--allow-shared-build` is required, and it says what this setup is: **the
build attests itself.** The `build` step runs as the same service account
that signs. It, or anything it compiles and runs, could ask the metadata
server for the same token and sign a provenance saying anything; a step
that runs first can also replace what the `provenance` step executes,
the verified attester included: it sits in the workspace every step
shares. The
attester refuses to run this way unless told to. What such a provenance
gives is a signed record, by the build's own account, of which build and
commit produced an image: useful to find out what happened, not evidence
that the build was not tampered with. Images the build declares under
`images:` are pushed after the last step and are not seen from inside.

## Verifying

Pin the signer, then read the claims:

```sh
slsa-verifier build widgets.provenance.json sha256:<image digest> \
  --param expected_source:github.com/acme/widgets \
  --signer 'sigstore::https://accounts.google.com::attester@PROJECT.iam.gserviceaccount.com' \
  --require-signatures
```

The signer is the service account the attester ran as: the attesting
build's own account in the recommended setup, the watched build's in the
other. `builder.id` names the trigger that started the build and is a claim
the watcher recorded; trust it only as far as the signer.
