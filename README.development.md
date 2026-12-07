# Development

## Build and test

Requires the .NET 10 SDK. On Windows the tests also run against the .NET Framework 4.7.2 build of
the library.

```bash
dotnet build McuImageSigner.slnx -c Release
dotnet test McuImageSigner.slnx -c Release
```

## Layout

- `McuImageSigner`: library with `ImageSigner`, `ImageVerifier` and `SigningKey`, published as the
  `McuImageSigner` package for net10.0 (no package dependencies) and net472. What differs between
  the two is in `Platform/`.
- `McuImageSigner.Tool`: the `mcusign` .NET tool package. It carries its own copy of the library.
- `McuImageSigner.Tests`: unit, command line and golden vector tests.

## Try a local build

The version of a local build can be older than, or a pre-release of, what is on nuget.org, so
install it to a folder of its own and name the version that `dotnet pack` printed:

```bash
dotnet pack McuImageSigner.Tool -c Release -o artifacts
dotnet tool install mcusign --tool-path artifacts/tool --source artifacts --version <version>
```

## Strong name

The library is signed with `McuImageSigner.snk`, committed on purpose so that every build has the
same identity. A strong name is not a security measure. Don't replace the key: assemblies built
against the published package would no longer load.

## Golden vectors

The tests compare against golden vectors in `McuImageSigner.Tests/Fixtures`, made with imgtool
2.1.0, including those for external signing: the digest and payload to sign, and each signature as
imgtool writes it (`.sig`: DER for ECDSA, the PSS signature for RSA) and, for ECDSA, as r||s
(`.rawsig`). The keys there are for tests only, never sign firmware with them. To regenerate the
vectors, or to check both tools against each other (the latter needs a Release build):

```bash
pip install -r tools/golden/requirements.txt
python tools/golden/generate.py
python tools/golden/crosscheck.py dotnet McuImageSigner.Tool/bin/Release/net10.0/mcusign.dll
```

## Release

Pushing a version tag publishes the `mcusign` and `McuImageSigner` packages to nuget.org. The publish job uses nuget.org
[trusted publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing), so there is no
long-lived API key to store. It needs:

- a trusted publishing policy on nuget.org for this repository and the `ci.yml` workflow;
- a `NUGET_USER` repository secret with the nuget.org profile name (not the email address) of the
  account that owns the policy.

The tag must be `v` followed by the version of the tagged commit on `main`, which
Nerdbank.GitVersioning computes from `version.json`:

```bash
dotnet tool install --global nbgv
nbgv tag
git push origin <the tag it created>
```

Pushing the tag also writes the notes of the GitHub release (`generate-changelog.yml`), creating the
release if needed and replacing its notes otherwise. Merged pull requests are listed under every
section whose label they have; those with none of these labels go under "Other changes".

| Label | Section |
| --- | --- |
| `breaking-changes` | ⚠️ Breaking Changes |
| `enhancement` | New Features and enhancements |
| `bug` | Bug Fixes |
| `accessibility` | Accessibility |
| `documentation` | Documentation |
| `configuration-ci-cd` | Build and CI/CD |
