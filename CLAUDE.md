@AGENTS.md

## Claude Code Worktree Notes

- If running in a non-login shell where `node` is not yet on `PATH`, prefix shell commands with `. "$HOME/.nvm/nvm.sh" &&` (Node 24 is managed via `nvm`).
- When modifying or adding files under `src/backends/postgres/`, also read `@src/backends/postgres/AGENTS.md` before writing code.
- Always run `npm run test:quiet -- <file>` and `npm run verify:fork` (never bare `npx vitest run`) so passing test runs emit 1-line summaries instead of flooding context.
