# Contributing

This repository is **public**. Everything merged here is published, so three rules hold for every change.

## 1. Pull requests only

- Never push to `main`. Work on a branch and open a pull request; a maintainer merges.
- Keep a PR to one practice or one fix. One push per review round.
- Every PR runs CI: the `privacy-gate` job and the `tests` job. Both must be green.

## 2. The privacy gate

`scripts/privacy-gate.py` fails on secrets, email addresses, IP addresses, hostnames other than `example.com`
and `github.com`, absolute home paths, and every word on the deny list.

- **Use neutral names** in content: `agent-bot`, `example-org/example-app`, `prod.example.com`, `<OWNER>`.
- **The deny list is never committed.** Locally, put your private words (company, product, people, logins,
  hosts, id prefixes) one per line in `.privacy-denylist` at the repo root (an entry matches whole words; a
  `*` at either end drops that boundary, so `acme*` also matches `AcmeClient`) (it is git-ignored), or in the
  `PRIVACY_DENYLIST` environment variable. Locally, without a deny list the gate fails on purpose. In CI the
  list comes from the `PRIVACY_DENYLIST` secret in a GitHub environment named `privacy-gate` whose deployment
  branches are limited to `main`. Pull requests from this repository get the deny list only through the
  `privacy-gate-denylist` job (`.github/workflows/privacy-gate-pr.yml`). It runs after `ci`, from `main`'s copy
  of the workflow and the gate, and reads the change as data. It posts the commit status `privacy-gate-pr`,
  which the ruleset requires from the privacy-gate App only (`docs/privacy-gate-pr.md`). Without the secret
  the gate fails and the status is a failure. The `privacy-gate` job on a pull request has no secret. Pushes
  to `main` run `privacy-gate-main` in the same environment, which fails without the secret.
- **Pull requests from forks.** The deny list never runs on them in CI: their author could use any result to
  test guesses for the private words. CI runs the base branch's gate on them without the deny list and posts
  `privacy-gate-fork`, never `privacy-gate-pr`, so a fork pull request cannot pass the required check on its
  own. Before taking one in, a maintainer reads the diff and runs, from a clean checkout of `origin/main` with
  the deny list set, `scripts/check-fork-pr.sh <number>`. It fetches the pull request's commits as data and
  runs main's own gate over them. Then the maintainer pushes the same commits to a branch here and opens a pull
  request from it (`docs/privacy-gate-pr.md`). Never check out a fork's branch and run its scripts with the
  deny list around: its copy of the gate, or any file in it, could read the list.
- Run it before every push: `python3 scripts/privacy-gate.py`. With `--commits origin/main..HEAD` it also
  checks your commit messages and every line your commits add, so data you added and removed again (still in
  the public history) is caught too.
- Install it as a pre-commit hook: `./install.sh --target claude-code --pre-commit yes` (or add
  `python3 scripts/privacy-gate.py --staged` to your own hook).
- A finding is fixed by removing the data, never by weakening the gate in the same PR.

## 3. Evidence

Every PR body has an `## Evidence` section (template: `templates/evidence.md`): the commit, what you ran, what
happened (command output, logs or screenshots), and what you could not verify. Check it with
`python3 skills/verify/evidence.py --head <sha> < body.md`. A PR without evidence of its changed path is
reviewed as "unverified".

## Adding a practice

Use the `practices-contribute` skill (`skills/practices-contribute/`), or by hand: copy an existing page in
`practices/`, fill in what it is, why, evidence that it worked (generic numbers only), its source with a link
and licence, and its date; add it to `practices/README.md` and a line to `CHANGELOG.md`. Text adapted from
someone else keeps their attribution and licence notice.
