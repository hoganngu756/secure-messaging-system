<!-- Owner: shared -->
# Contributing

## Rules

- `main` is protected: no direct commits.
- Work on short-lived branches (1 to 3 days), named `feat/...` or `fix/...`.
- Run `git pull --rebase origin main` before opening a PR.
- The other person approves every PR. That approval is also the crypto review,
  so work through the checklist in the PR template.
- Squash-merge, then delete the branch.
- Commit messages are `area: what changed`, for example
  `records: verify tag before decrypting`.
- Changing an interface in `common/` or `config.json` needs a heads-up to the
  other person, plus an `API.md` update in the same PR.
- Never commit private keys.

## Branch protection (set once on GitHub)

Settings → Branches → add a rule for `main`:

- Require a pull request before merging, with 1 approval.
- Require status checks to pass: select `test` (it appears after CI has run once).
- Block force pushes.

Private repositories on a free GitHub plan may not enforce these rules.

## Day-to-day commands

```sh
# Start from an up-to-date main
git switch main
git pull --rebase origin main
git switch -c feat/records-seal

# Work in small commits
pytest
git add -p                       # use `git add <path>` for new files
git commit -m "records: add seal"

# Before the PR
git pull --rebase origin main
pytest
git push -u origin HEAD
gh pr create                     # or open the PR on github.com

# Address review comments with new commits, then
git push
# After another rebase of a pushed branch:
git push --force-with-lease

# Once approved and CI is green
gh pr merge --squash --delete-branch
git switch main
git pull --rebase origin main
git branch -D feat/records-seal  # only if the local branch still exists
```
