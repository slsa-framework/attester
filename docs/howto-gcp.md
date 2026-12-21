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
  - id: attest
    name: golang
    entrypoint: bash
    args:
      - -c
      - |
        set -e
        go install github.com/slsa-framework/attester@latest
        attester watch "gcb://$PROJECT_ID/$LOCATION/${_WATCHED_BUILD}" \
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

  - id: provenance
    name: golang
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
        go install github.com/slsa-framework/attester@latest
        attester watch --allow-shared-build \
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
that runs first can also replace what the `provenance` step executes. The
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
