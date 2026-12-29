# Releasing

Publishing is a maintainer's action, by hand, with multi-factor authentication,
from a trusted machine. **No credential that can publish this package exists in
this repository, and none should.**

## Why it is not automated

An npm automation token — the kind a workflow needs — is a bearer secret that
bypasses two-factor authentication *by design*: that is what makes it work
unattended, and exactly what makes it worth stealing. Anything that can read
the repository's secrets can publish — a compromised workflow, a malicious
build-time dependency, a pull request that edits a workflow file — and two
factors protecting the account mean nothing while a token beside it can
publish without them. So the trade is made deliberately and in the other
direction: this project gives up unattended releases, and npm provenance with
them, and keeps the property that publishing requires a human holding a second
factor.

The long form of that argument — what provenance would buy, and the trusted
publishing setting that could one day restore it without a stored secret —
lives with the codec, which made the same trade first:
[MetrologicalCBOR.TS/docs/releasing.md](https://github.com/Vanaheimr/MetrologicalCBOR.TS/blob/master/docs/releasing.md).

## Prepare the release

The commands below use Bash. Set `VERSION` to the chosen version without a
leading `v`. Until 1.0, use a minor release for behavior or API changes.
Start from a clean checkout of the reviewed release branch. Check that the
intended source, new files, tests and API snapshot are already committed.

```bash
git status --short
npm ci
npm version "${VERSION:?Set VERSION first}" --no-git-tag-version
```

Move the release notes from `[Unreleased]` into a dated section headed
`## [X.Y.Z]` in [CHANGELOG.md](../CHANGELOG.md). Check the README as it will
appear on npm. Use absolute links for files outside the tarball.

## Test a coordinated codec release

When the locked codec is awaiting publication, build and pack it first.
Use that exact archive to populate npm's content cache before installing
COSE dependencies. Pass the same path to the consumer test.

```bash
npm cache add "$CODEC_TGZ"
npm ci --prefer-offline
npm run verify
npm run test:package -- "$CODEC_TGZ"
```

The consumer checks the archive against the lockfile and loads both packages
from one installation. Publish the codec first. Compare its npm
`dist.integrity` with the locked digest and repeat the normal checks below
with a fresh npm cache before releasing COSE.

## Verify the versioned tree

```bash
npm run check:release -- "v$VERSION"
npm run verify
npm run test:package
git status --short
```

The version check compares the intended tag with the manifest, both lockfile
versions and the newest release in the changelog. Review the file list printed
by npm pack. It should contain package.json, dist/, README.md, LICENSE, NOTICE
and CHANGELOG.md. The package check installs the tarball into a temporary
project, runs the ESM and CommonJS checks, then compiles and runs a consumer
of the previous API. It needs npm registry access or cached dependencies.

## Commit before signing

`--no-git-tag-version` leaves the version edits uncommitted. Stage the reviewed
files explicitly, including any new files required for this release. Check
that no intended changes remain outside the commit.

```bash
git add -- package.json package-lock.json CHANGELOG.md
git diff --cached --check
git diff --cached
git commit -m "Release v$VERSION"
git status --short
```

Only continue with a clean tree. Sign the release commit's tag, verify it and
push the branch and tag. Update the configured mirrors if applicable.

```bash
git tag -s "v$VERSION" -m "v$VERSION"
git tag -v "v$VERSION"
git push origin HEAD "v$VERSION"
```

## Publish manually

Wait for the read-only [tag workflow](../.github/workflows/tag.yml) to pass
the version, verification and installed-package checks. The workflow has no
publish credentials. Stay on the verified commit with a clean working tree
and check the npm account before publishing.

```bash
git describe --exact-match --tags HEAD
git status --short
npm whoami
```

Confirm that the tag shown equals `v$VERSION` and that the account is correct.

```bash
npm publish
npm view "@vanaheimr/cose@$VERSION" version dist.fileCount dist.unpackedSize
```

npm runs `prepublishOnly` to verify the package again and requests the
second factor. Confirm that the published
version and file counts match the rehearsal.
