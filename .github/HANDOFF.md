# HANDOFF: adibirzu-plugins

Updated: 2026-12-14 from `main` at `1984180da490011044e164c8851d40f6c0a51900`. Facts below were read from the repo and GitHub on that date; anything not found is marked unknown.

## Purpose
- Claude Code plugin marketplace with seven catalog plugins, some maintained here and some remote; the plugin table in README.md is the authoritative list
- Repo: adibirzu/adibirzu-plugins (public); default branch `main`.

## Done
- Latest commit on `main`: 2026-11-20 chore(marketplace): remove multillm plugin from the public catalog (#10)
- Recent history:
  - 1984180 2026-11-20 chore(marketplace): remove multillm plugin from the public catalog (#10)
  - 48d4f28 2026-11-20 feat(marketplace): v2 catalog, poteto/ci-cd plugins, CI/SBOM and security baseline (#7)
  - 98a2441 2026-11-12 Merge pull request #6 from adibirzu/codex/upstream-jd-guard-correction
  - fa1bc9d 2026-10-11 fix: preserve advisory recovery and policy-owned PRD review
  - 20fd514 2026-10-11 no-mistakes(document): Align Codex manifest with authoritative JD review policy

## Next
1. Review and land or close the 1 open PR(s) listed below.

## Branch and PR
- Base: `main` at `1984180da490011044e164c8851d40f6c0a51900`.
- Open PRs:
  - #11 ci: bump cyclonedx-python-lib from 11.12.0 to 11.13.0 in /.github/ci in the ci-tools group (`dependabot/pip/dot-github/ci/ci-tools-a478a28c35`)
- Open issues (up to 10):
  - none

## Resume
Run from the repository root (commands are in README.md, Development):
```sh
python3 -m unittest discover -s tests -v
python3 plugins/coding-cicd-hardening/scripts/check_workflows.py .
```
Both need only the Python standard library.
- CI workflows: ci.yml, sbom.yml.

## Do not repeat
- unknown: no record of failed attempts or already-green checks was found in the repo.

## Model or lane
- Follow fleet policy: the author and the reviewer come from different model families; Adi decides merges and deploys.
- Repo-specific model rules: unknown (no AGENTS.md or CLAUDE.md).

## Pointers
- Status owner: unknown.
- Other state files present: none.
- This file lives in `.github/` because the repo test `test_repository_holds_only_marketplace_content` allows only a fixed set of root entries.
- Re-check with `python3 -I "<path-to-harness-library>/tools/hl-handoff-audit.py" --check --repo "<path-to-this-checkout>"`.
