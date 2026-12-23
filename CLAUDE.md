@AGENTS.md

## Claude Code Worktree Notes

- If running in a non-login shell where `node` is not yet on `PATH`, prefix shell commands with `. "$HOME/.nvm/nvm.sh" &&` (Node 24 is managed via `nvm`).
- When modifying or adding files under `src/backends/postgres/`, also read `@src/backends/postgres/AGENTS.md` before writing code.
- Always run `npm run verify:fork` and ensure a clean commit on your worktree branch before finishing a task.
