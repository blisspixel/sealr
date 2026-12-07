# Repository instructions

The only permitted author and public attribution identity is Nick Seal
<32712898+blisspixel@users.noreply.github.com>, GitHub username blisspixel.
Do not add Codex, Claude, Anthropic, OpenAI, ChatGPT, Copilot, other assistant,
model, vendor, tool, or coauthor credits anywhere in public repository content.
This includes commit messages, PR titles and bodies, release notes, annotated tag
messages, documentation, README files, images, and UI text. Do not add attribution
trailers, signatures, footers, badges, or negative disclaimers such as "not by"
that name these tools. Do not add Co-Authored-By or similar trailers.
Do not use emojis or em dashes. Keep documentation current and tidy.
Preserve third-party copyright, license, NOTICE, and other legal attribution.
These rules never authorize removing or rewriting required legal notices.
Instruction files may name the prohibited credits to define this policy.

Enable the local commit guard in both sealr and sealr-validation checkouts with
`git config core.hooksPath .githooks`. The hook must have its executable Git mode.
Run `python scripts/verify_attribution.py --ci` before publication. Check prepared
PR, release, or tag text with
`python scripts/verify_attribution.py --text-file <path>`.
Apply these checks automatically without waiting for human approval.

## Start tidy, stop tidy

Work in this repository may come from several agent tools, and sessions can end partway through a task.

- **Check first.** Before starting new work, run `git fetch --prune` and check `git worktree list`, local and remote branches, and open PRs. Finish, merge, or park leftover work instead of starting a parallel attempt. Squash merges hide merged work from ancestry, so check PR state, not only `git branch --merged`.
- **Checkpoint and hand off.** Commit and push at meaningful checkpoints. Before stopping, leave a short handoff note (in the PR or commit message) saying what is done and what is next.
- **Keep the tree clean.** Test fixtures, scratch scripts, logs, and generated output go only in the designated test or temp locations or a gitignored scratch directory (for example `.agents/`, added to `.gitignore`). Never leave throwaway test files elsewhere in the tree, and remove scratch artifacts before finishing.
- **Keep branches short-lived.** Merge promptly and delete branches after merge. Keep GitHub current: push finished work, update or close PRs, and close finished issues.
- **Goal state.** One `main` with CI passing. Never leave `main` red or work stranded on side branches.
- **Remove only with evidence.** Remove a worktree or branch only once its work is merged, contained in `main`, or pushed to the remote. Never use `--force` to remove one; report anything uncertain instead of deleting it. Run `git worktree prune` for entries whose directories are gone.
- **Ask when unclear.** If it is unclear whether leftover work should be finished, kept, or removed, or what the intended state is, stop and ask instead of guessing.

## TCB change control and exact-candidate validation

[CONTRIBUTING.md](CONTRIBUTING.md) is the canonical change-control contract. Before editing runtime library code, identity or policy contracts, or release surfaces, follow these routes:

- **TCB changes (`crates/sealr/src/**`).** Name the affected invariants, failure cases, and any dependency or authority delta in the PR. Keep hand-written TCB diffs focused and separated from generated files. Regenerate `docs/tcb-report.md` with `pwsh -NoLogo -NoProfile -File scripts/generate_tcb_report.ps1` and verify it with `scripts/verify_tcb_report.ps1`. New runtime dependencies must satisfy [docs/format-support.md](docs/format-support.md) and [docs/codec-dependency-gates.md](docs/codec-dependency-gates.md).
- **Immutable identity, profile, and evidence contracts.** Never rewrite historical identifiers, digests, layouts, or published measurement reports (including `docs/wheel-compatibility-*.md` and `crates/sealr/tests/conformance/*.json`). Changing interpreted meaning, an identity encoding, or a denial classification requires a new versioned profile, policy, or schema identifier.
- **Verification scripts and CI matrix.** Match local checks to the surface you touch, and check `.github/workflows/ci.yml` for the required promotion matrix:
  - Unit and workspace tests: `cargo test --locked --workspace --all-features`, `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`, `cargo fmt --all -- --check`.
  - Contract and packaging gates: `scripts/verify_docs.ps1`, `scripts/verify_tcb_report.ps1`, `scripts/verify_dependency_budget.ps1`, `scripts/verify_third_party_licenses.ps1`, `scripts/verify_crate_package.ps1`, `scripts/verify_adopter_contract.ps1`, `scripts/verify_candidate_surface.ps1`, `scripts/verify_assurance.ps1`.
  - Independent and hosted promotion gates: real-kernel Landlock ABI 2 admission (`scripts/verify_kernel_floor.sh`), independent identity and canonical evidence verification (`sealr-identity-verifier`), the 14-class ZipDiff gate, source-independent packaged consumer builds (`tests/packaged-consumer` and `tests/pypa-installer-consumer`), native release packaging (`scripts/verify_native_package.ps1`), and release candidate verification (`scripts/verify_release_candidate.sh`).
- **Exact-candidate reporting.** State the exact commit or packaged candidate and the immutable policy or profile evaluated. Do not describe a local or partial subset pass as full hosted CI, real-kernel, packaged-consumer, or release qualification. Remaining technical assurance work is tracked in [docs/near-term.md](docs/near-term.md).
