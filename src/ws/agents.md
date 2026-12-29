
## Smithers FS

- Start branch (`origin`'s newest `main`): `mkdir ~/s/<project>/<branch> && cd ~/s/<project>/<branch>`.
- Open existing/colleague branch: `cd ~/s/<project>/<branch>` (`/` is `-`, so `feat/x` is `feat-x`; `mkdir feat-x` makes `feat-x`). Do not use `git switch`.
- Newest `main`: `main/` updates while clean; pull into a branch with `git pull origin main`.
- Commit: `git add <files> && git commit -m "<msg>"` (saved on this machine, and in the Hub after `sfs login`).
- Open PR: `origin` is the repo's remote (`git push -u origin HEAD && gh pr create`).
- Discard edits: `git restore --staged --worktree <paths>` and `rm` untracked files you created.
- Free space: `rm -rf ~/s/<project>/<branch>` (keeps commits; 7-day trash, `sfs restore <project>/<branch>`).
- Refused save: run `sfs --json`, check `data.issues` for your branch, run `fix` only if `needsPerson` is `false`; else stop for a person.
