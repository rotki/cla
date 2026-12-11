# rotki/cla

The Contributor License Agreement GitHub App for the rotki organization. It sets the
`license/cla` status on pull requests, serves the signing and admin pages, and keeps the
signatures in a local data directory with a hash-chained audit log. It ships as two Go binaries,
`/server` and `/cla-tool`, in a `scratch` image published to Docker Hub as `rotki/cla`.

This file is the maintenance guide for coding agents and the humans working with them. The
`README.md` and `docs/` explain what the service does and how to run it; this guide links there
instead of repeating it.

- [docs/development.md](docs/development.md): building, testing, CI and releases.
- [docs/deploy.md](docs/deploy.md): configuration (the environment table), the GitHub App and
  running it.
- [docs/operations.md](docs/operations.md): `cla-tool` maintenance, backups and restore.
- [docs/design.md](docs/design.md): the data directory format, the audit log and the security
  model.

## Toolchain

- **Go**, the version in `go.mod` (`go` directive). The `golang:<version>-alpine` image in the
  `Dockerfile` names the same version, pinned by its index digest.
- **golangci-lint**, the version in `.github/workflows/ci.yml`. A system binary built with an
  older Go fails with an export data error, so run that version through Go:
  `go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@<version> run ./...`.
- **govulncheck**, the version in `ci.yml` and the `Makefile`.
- **Node.js 24** (`.nvmrc`) and **pnpm 12** (`packageManager` in `package.json`), only for
  commit-lint and the release notes.
- **Docker** with Buildx, and for the image checks below **trivy** and **dive**.
- **actionlint**, **zizmor** and **typos**, for `make check`.

## Layout

- `cmd/cla-server/`: the service. `/server healthcheck` is the container health check.
- `cmd/cla-tool/`: one-off maintenance commands (`seed`, `import`, `verify`, `rekey`, `backup`,
  `decrypt`), described in `docs/operations.md`.
- `internal/webhook/`: receives GitHub App events, verifies them and queues work.
- `internal/check/`: decides whether a pull request's commit authors are covered, and sets the
  status and the comment.
- `internal/reconcile/`: sweeps open pull requests on a timer.
- `internal/web/`: the signing and admin pages, server-rendered from `templates/` and `static/`.
- `internal/store/`, `internal/records/`, `internal/audit/`: the data directory, its records and
  the audit log. Their format is documented in `docs/design.md`.
- `internal/seal/`: age encryption of the personal part of a signature record.
- `internal/githubapp/`, `internal/org/`: the GitHub client and org membership questions.
- `internal/config/`: settings from the environment. `internal/site/`: branding from
  `config.json`.
- `internal/alert/`, `internal/logging/`, `internal/limits/`, `internal/version/`: Discord alerts,
  the JSON logger, container memory limits, and the version set through `-ldflags`.
- `internal/fakegh/`: an in-memory fake of the GitHub endpoints, for tests and `make preview`.
- `scripts/check-image.sh`: asserts the exact build context and image contents.
- `.dockerignore` is an allowlist: a new kind of file reaches the build only if it is listed
  there and in `scripts/check-image.sh`.

## Commands

| Command | What it does |
| --- | --- |
| `make test` | `go test -race ./...` |
| `make test-cover` | The same with a per-package coverage table |
| `make lint` | golangci-lint (see Toolchain for the version) |
| `make build` / `make build-tool` | The two binaries |
| `make preview` | The pages against `internal/fakegh`; any login is an org admin |
| `make check` | Tests, lint, `go vet -tags preview`, govulncheck, actionlint, zizmor, typos |
| `scripts/check-image.sh` | Build the image and check its context and contents |
| `pnpm exec commitlint --from main` | Check the branch's commit messages |
| `GITHUB_TOKEN=x pnpm exec changelogithub --dry` | Preview the release notes |

## Conventions

- Conventional commits, with a scope where one fits (`fix(webhook): ...`, `build(deps): ...`).
  commit-lint runs in CI on every commit and on the pull request title. Only `feat` and `fix`
  commits reach the release notes.
- A new environment variable goes into `internal/config/`, its test, and the table in
  `docs/deploy.md` together.
- A change to the data directory, record or audit log format updates `docs/design.md`, and
  `cla-tool verify` must still accept existing data directories.
- JavaScript dependencies are pinned exactly (`saveExact` in `pnpm-workspace.yaml`).

## Hard rules

- **Never read, print or commit real secrets or personal data:** `.env`, the age identity, the
  GitHub App private key, webhook secrets, data directories, backups and exports. Tests use
  generated keys and `internal/fakegh`.
- **Keep version pins in step.** The Go version in `go.mod` and the `golang` image digest in the
  `Dockerfile` change together.
- **Do not widen what reaches the image.** `.dockerignore` and `scripts/check-image.sh` only
  change together, and only with a reason in the pull request.
- **Do not widen the GitHub App's permissions or events quietly.** A change there is called out in
  the pull request, since the org has to approve it.
- **Do not lower a check to make it pass.** No `//nolint`, skipped tests, zizmor ignores or
  lowered dive thresholds, unless the commit explains why the check is wrong for this case.

## Verify before you finish

A change is done when the checks for it pass locally. Report which commands you ran and their
result; if you skipped one, say so and why.

| You changed | Run |
| --- | --- |
| Go code | `make test`, `make lint`; a test that fails without your change |
| The pages | Also `make preview` and look at the page |
| `Dockerfile`, Go version or Go dependencies | Also everything under "Checking the image" |
| `.github/workflows/` | See "Workflow changes" |
| `package.json` or the lockfile | `pnpm exec commitlint --from main` and the changelogithub dry run |

When a check fails, find the cause. Do not retry until it passes, and do not change a test to
match broken behavior.

## Checking the image

After a change to the `Dockerfile`, the Go version or the Go dependencies, and before a release,
build the image and scan it:

```bash
docker buildx build --platform amd64 --pull --load -t local/cla:check .
scripts/check-image.sh local/cla:check
trivy image --scanners vuln,secret,misconfig local/cla:check
CI=true dive --ci --lowestEfficiency=0.95 --highestUserWastedPercent=0.05 local/cla:check
govulncheck ./...
```

Expect no trivy or govulncheck findings, 100% efficiency in dive, user `65532:65532`, and a
health check of `/server healthcheck`. What each tool misses:

- The image is `scratch`, so trivy has no OS packages to read: it checks the Go version and
  module list embedded in `/server` and `/cla-tool`. It reports a vulnerable module or standard
  library package whether or not the code calls it, and its database can lack advisories that
  exist only in the Go vulnerability database.
- `govulncheck ./...` on the source reports what the code reaches, so run it as well. Binary mode
  (`-mode=binary`) also flags packages that are linked but never imported; check those against
  the source result before treating them as real.
- dive measures wasted space between layers, not what is in them. `scripts/check-image.sh`
  checks the exact contents.

Put the results in the pull request. A finding left in place is fine when nothing reaches it, but
say which one and why there. As of 2026-12 none is left.

## Git and pull requests

- Branch names: `type/short-description` (`fix/webhook-retry`), never an agent-tool prefix such
  as `claude/`. Pull requests target `main`.
- End every commit you create or amend with exactly one of each trailer, after a blank line:

  ```text
  LLM-Model: <provider>/<model-id>
  Harness: <harness-name> <version>
  ```

  Use the model selected in the current session, and the version of the harness process that
  runs you, not of a CLI on `PATH` (a desktop app ships its own copy). Walk up the parent
  processes (`ps -o pid=,ppid=,args= -p <pid>`) to the binary and ask it for `--version`. If you
  cannot verify either value, ask before committing.
- No AI `Co-Authored-By` trailers and no "generated with" lines in commits, pull requests or
  code.
- Do not push to `main`, merge pull requests or create tags unless the maintainer asks for that
  specific step.

## Recording what you learn

Before you finish, ask whether you hit something the next person would trip over. If you did,
first try to make a tool catch it: a linter setting, a test or a CI check. Write it down only
when no tool can, short and with the fix or the reason, in this file and in the same pull
request. Unfinished work goes to the maintainer as a proposed GitHub issue, never as a to-do list
in this file.

## Dependency updates

`.github/renovate.json5` configures Renovate with a Dependency Dashboard and pull requests only on
approval, a 7-day release-age cooldown, Go and the `golang` image grouped, and Node held to 24.x.
`pnpm-workspace.yaml` applies the same 7-day minimum to pnpm. Renovate does not see the busybox
pin in `scripts/check-image.sh` or the govulncheck version in the `Makefile`; update those by
hand.

Prefer one batched maintenance pass over many single updates, and do one before a release:

1. Start from an up to date `main` on a branch such as `chore/deps-update`.
2. Gather the state: `go list -m -u all`, `pnpm outdated`, `pnpm audit`, the action pins
   (`grep -rhoE 'uses: [^ ]+@[0-9a-f]{40} # v[0-9.]+' .github/workflows | sort -u`) against each
   action's latest release, and the tool versions under "Toolchain".
3. Skip anything younger than 7 days: `go list -m -json <module>@<version>` (`Time`),
   `npm view <package> time --json`, `gh release view` for actions.
4. Update:
   - Go modules: `go get <module>@<version>`, then `go mod tidy`.
   - The Go version: `go.mod` and the `Dockerfile` image, with the index digest from
     `docker buildx imagetools inspect golang:<version>-alpine`.
   - pnpm packages: `pnpm add -D -E <package>@<version>`; pnpm itself with
     `corepack use pnpm@<version>`. A vulnerable transitive package with no parent update gets a
     scoped override in `pnpm-workspace.yaml`, with a comment on why it is safe and when to drop
     it.
   - Actions: the commit SHA from `gh api repos/<owner>/<repo>/commits/<tag> -q .sha`, with the
     version in the trailing comment.
5. Read the release notes of every minor or major update. An update that deprecates an API this
   repository uses, or changes key or data formats, gets its own pull request.
6. Verify with the table above, including "Checking the image".
7. Commit in parts: `build(deps): ...` for Go modules and for the pnpm tools, `ci: ...` for
   actions and workflow tool versions, `fix(docker): ...` for a Go version that fixes advisories.

## Workflow changes

Check any change under `.github/workflows/`, pin bumps included, with both tools:

```sh
actionlint
GH_TOKEN=$(gh auth token) zizmor --persona auditor .github/workflows
```

The baseline for both is no findings. Keep the existing patterns: `permissions: {}` at the top
level with per-job grants, `persist-credentials: false` on checkout, SHA pins with a version
comment, and outside input passed to `run:` through `env:`.

## Releasing

Releases use semantic versions, `vX.Y.Z`. There is no version file and no release commit: the
tag goes on the `main` commit being released, and `docs/development.md` describes what the
release workflow then does (release notes, the multi-platform image, SBOM and signed provenance).
Only a maintainer cuts a release, since it publishes to Docker Hub.

1. `main` is green and holds everything for the release; the image check above is clean on it.
2. Preview the notes: `GITHUB_TOKEN=x pnpm exec changelogithub --dry`.
3. Tag and push: `git tag vX.Y.Z <commit>` and `git push origin vX.Y.Z`.
4. Approve the `image` job in the `dockerhub` environment.
5. Verify: `gh release view vX.Y.Z -R rotki/cla` and
   `gh attestation verify oci://docker.io/rotki/cla:X.Y.Z -R rotki/cla`.

Deploying is rotkehlchen-infra's job: it pins `cla` and `cla_image_digest` (the index digest from
`docker buildx imagetools inspect rotki/cla:X.Y.Z`). Agents in this repository do not deploy.

## Repository settings

These live in GitHub, not in the repository. Keep this list current when they change.

- Ruleset `main`: no deletion or force push; pull requests need 1 approving review with code
  owner review; required checks `go`, `build-docker`, `commit-lint`, `check-typos`, `zizmor`,
  `analyze (go)` and `analyze (actions)`.
- Rulesets on `refs/tags/v*`: only maintainers create release tags, and nobody updates or deletes
  them.
- Environment `dockerhub`: deployments from `v*` tags only, with required reviewers. It holds
  the `DOCKERHUB_TOKEN` secret and the `DOCKERHUB_USERNAME` variable.
- `CODEOWNERS` assigns everything to `@rotki/infra-maintainers`.
