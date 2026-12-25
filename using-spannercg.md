# Use SpannerCG with your AI agent

This guide is for engineers who use the shared graph through an AI coding agent. It covers agent configuration, asking questions within and across repos, searching code in the dashboard, and verifying that everything works.

You never index anything. You read graphs that the platform team already published.

## Table of contents

- [Prerequisites](#prerequisites)
- [How your agent uses SpannerCG](#how-your-agent-uses-spannercg)
- [Configure your agents](#configure-your-agents)
- [Ask questions about a repo](#ask-questions-about-a-repo)
- [Ask questions across repos](#ask-questions-across-repos)
- [Search code in the dashboard](#search-code-in-the-dashboard)
- [Verify your setup](#verify-your-setup)
- [Troubleshoot](#troubleshoot)
- [Reference](#reference)

## Prerequisites

- Your platform team has onboarded repos to a shared Google Cloud Spanner instance (or you have indexed repos into a local Spanner Omni container on this machine). To check, run `spannercg repos`.
- You configured this machine once with `spannercg connect` (for a team Cloud Spanner instance) or `spannercg setup --backend omni` (for a local Spanner Omni container on `localhost:15000`). The [quick start](README.md#get-started) covers both.
- You use an agent that supports MCP, such as Claude Code, Cursor, Codex CLI, opencode, Hermes Agent, Gemini CLI, Antigravity, or Kiro.

## How your agent uses SpannerCG

Your agent gets one tool, `spannercg_explore`. The tool takes a question or a few symbol names and returns the relevant source code, the call paths between the symbols, and a list of what depends on them. One call usually replaces a long chain of file reads and searches. A second tool, `spannercg_list_repos`, lets the agent list every repo on the instance.

You don't call these tools yourself. The agent picks them up automatically after you configure it.

## Configure your agents

Use the **SpannerCG plugin** for Antigravity, Claude Code, Codex, or team-wide rollouts. For other supported agents, use the **CLI installer** (`spannercg install`). For [DeepSeek Harness](#configure-deepseek-harness) or other MCP agents, configure the MCP server manually.

### Install as an agent plugin (recommended)

Installing the plugin bundles the SpannerCG MCP server, usage skills (`spannercg` and `spannercg-setup`), and conditional agent rules as one toggleable unit managed by your agent.

- **Antigravity:**

  ```bash
  agy plugin install https://github.com/cloudspannerecosystem/spannercg/plugin
  ```

- **Claude Code:**

  ```bash
  claude plugin marketplace add cloudspannerecosystem/spannercg
  claude plugin install spannercg@spannercg
  ```

  When running as a Claude Code plugin, tools are namespaced under `mcp__plugin_spannercg_spannercg__*`. To avoid first-use approval prompts, add `"mcp__plugin_spannercg_spannercg__*"` to `permissions.allow` in `~/.claude/settings.json` (or `.claude/settings.json`).

- **Codex:**

  ```bash
  codex plugin marketplace add cloudspannerecosystem/spannercg
  codex plugin add spannercg@spannercg
  ```

After installing, ask your agent to **"Set up SpannerCG"** (or invoke `/spannercg-setup` in Antigravity or `/spannercg:spannercg-setup` in Claude Code) to check your `gcloud` credentials and connect to your team's Spanner instance. In sandboxed agents like Codex, run `npx -y @google-cloud/spannercg connect` once in your terminal instead. SpannerCG hot-reloads `~/.config/spannercg/config.json` automatically — no agent restart needed.

> **Avoid duplicate servers:** if you previously configured SpannerCG with `spannercg install`, run `spannercg uninstall` before installing the plugin so the agent doesn't launch two SpannerCG servers.

#### Roll out automatically across a team repo (Claude Code)

Platform teams that commit `spannercg.json` can also commit a `.claude/settings.json` snippet so every engineer who opens and trusts the repository gets the plugin wired up automatically:

```json
{
  "extraKnownMarketplaces": {
    "spannercg": {
      "source": {
        "source": "github",
        "repo": "cloudspannerecosystem/spannercg"
      }
    }
  },
  "enabledPlugins": {
    "spannercg@spannercg": true
  }
}
```

### Install via the CLI (other coding agents)

`spannercg connect` offers to configure your agents at the end. If you accepted, skip to [Verify your setup](#verify-your-setup).

1. Run the installer:

   ```bash
   spannercg install
   ```

   The installer lists the agents it detected, with the installed ones preselected.

2. Choose the location when prompted:

   - `global`: every project on this machine. This is the usual choice.
   - `local`: the current repo only.

3. Restart your agent session.

**Note:** Agents read MCP configuration at session start. A session that was already open doesn't see the new server until you restart it.

For scripted installs, use flags instead of prompts: `--target claude,cursor` names specific agents, `--target auto` takes every detected one, and `--yes` runs a non-interactive global install.

### Configure an agent that isn't detected

Any MCP-capable agent can use SpannerCG. The server is the command `spannercg serve --mcp` over stdio.

To see a ready-to-paste configuration, print one for a known agent:

```bash
spannercg install --print-config claude
```

The output is similar to the following:

```
# Add to ~/.claude.json

{
  "mcpServers": {
    "spannercg": {
      "type": "stdio",
      "command": "spannercg",
      "args": ["serve", "--mcp"]
    }
  }
}
```

Adapt this block to your agent's MCP configuration format, then restart the agent. For a TOML example, run `spannercg install --print-config codex`.

### Configure DeepSeek Harness

You can use the same SpannerCG indexes in the DeepSeek Harness (DSH) CLI and desktop app. First, [connect to your instance](README.md#connect-as-an-individual-engineer) (if you haven't installed the SpannerCG CLI globally, run `npx -y @google-cloud/spannercg connect`), then configure the MCP server in DSH.

#### Configure the DSH CLI

1. Save the following [DSH profile patch](https://github.com/deepseek-ai/deepseek-harness/blob/master/apps/cli/README.md#profiles) as `spannercg.yml`:

   ```yaml
   - insert:
       - id: mcp-spannercg
         name: '@deepseek-ai/dsh-mcp-client'
         config:
           serverName: spannercg
           transport: stdio
           command: spannercg
           args: [serve, --mcp]
   ```

   If you haven't [installed the SpannerCG CLI](README.md#install-the-cli-platform-team-and-other-coding-agents), replace the `command` and `args` fields with the following lines. Keep both fields at the same indentation level as `transport`.

   ```yaml
   command: npx
   args: ['-y', '@google-cloud/spannercg', 'serve', '--mcp']
   ```

2. In the directory where you saved `spannercg.yml`, run the following command to start the web profile:

   ```bash
   dsh web --patch ./spannercg.yml
   ```

   The patch applies until you stop DSH.

3. Optional: To load the patch automatically, add the entire `- insert:` block to the top-level list in `$DSH_HOME/profiles/web/cordis.patch.yml` (for the `web` profile only) or `$DSH_HOME/cordis.patch.yml` (for all profiles). The default `$DSH_HOME` is `~/.dsh`. If the file contains an empty list (`[]`), replace it with the block; otherwise, append the block without overwriting existing entries. The next time you start DSH, run `dsh web` without the `--patch` flag.

#### Configure the desktop app

1. In **Connectors**, add an MCP server.
2. In the **Name** field, enter `spannercg`.
3. Select **Local command**.
4. Enter the command for your installation. Add each argument in a separate field in the order shown.

   | Installation | Command | Arguments |
   |---|---|---|
   | Global SpannerCG CLI | `spannercg` | `serve`, `--mcp` |
   | Run with `npx` | `npx` | `-y`, `@google-cloud/spannercg`, `serve`, `--mcp` |

5. Click **Save**.

If the app can't find the command, enter the absolute path to the executable. On macOS or Linux, run `command -v spannercg` or `command -v npx` to find the path. If the app can't find `node`, add the directory that contains `node` to the connector's `PATH` environment variable.

#### Verify the connection

1. In a new DSH session, enter the following prompt:

   > Use `spannercg_list_repos` to list the indexed repositories and their revisions.

   If the instance has no indexed repositories, the connection works, but you need an indexed repository to complete the next step.

2. In the following prompt, replace `REPO_ID` with an ID from the list and `FUNCTION_NAME` with the name of a function in that repository:

   > Use `spannercg_explore` to find `FUNCTION_NAME` in `REPO_ID`. Which file defines the function?

3. Verify that both tool calls succeed and that the file path matches the indexed revision.

#### Disconnect SpannerCG

In the desktop app or web UI, open the `spannercg` server in **Connectors** and click **Delete**. In the DSH CLI, remove the SpannerCG entry from your `cordis.patch.yml` file, or omit `--patch` if you used a temporary patch.

### Uninstall

To remove the server from agents configured by `spannercg install`, run the following command:

```bash
spannercg uninstall
```

Project graphs and your machine configuration are left untouched. To remove the CLI itself, run `npm uninstall -g @google-cloud/spannercg`.

## Ask questions about a repo

Open an onboarded repo in your agent and ask about the code. SpannerCG is strongest on questions about structure and flow, where the answer is a path through the code:

> "How does a payment request reach the database?"

> "What happens between clicking Save and the confirmation toast appearing?"

> "What breaks if I change the signature of `ReservationService.release`?"

> "Where is retry handled for outbound webhooks?"

A good answer quotes the relevant functions, spells out the call chain between them, and lists what depends on them. The agent gets there in one or two `spannercg_explore` calls instead of reading files one by one.

**Note:** The graph reflects the last commit the platform team indexed, not your working tree. Your uncommitted changes are not in it. To see how fresh a repo's graph is, run `spannercg repos`.

**Note:** In a repo that isn't onboarded, nothing breaks. The agent falls back to its built-in file tools.

### Ask from the terminal

The same engine works without an agent:

```bash
spannercg explore "how does a stock reservation get released"
```

The command prints the relevant symbols' source, grouped by file, with the call path first. Related commands: `spannercg query NAME` finds symbols by name, and `spannercg node SYMBOL` prints one symbol's source with its callers and callees.

## Ask questions across repos

Every repo on the instance is queryable from anywhere, including repos you never cloned.

1. List the available repos:

   ```bash
   spannercg repos
   ```

   The output is similar to the following:

   ```
   Repos on instance spanner-code-knowledge:

     acme/payments-service · 6787b7c5 · java, python
     acme/checkout-web · 9f8e7d6c · typescript
     acme/inventory · 55aa01b2 · go
   ```

2. Name the repo in your question. The agent routes the question to that repo's graph:

   > "In `inventory`, how does a stock reservation get released when an order is cancelled?"

   > "How does `checkout-web` call the payments service? Which endpoints does it hit?"

   You can ask from any directory. For example, you can work in `checkout-web` and ask about `payments-service` without checking it out. The agent can also discover the repo list itself, so questions like "Which of our indexed repos define a Kafka consumer?" work too.

3. To do the same from the terminal, pass `--repo`:

   ```bash
   spannercg explore ReservationService release --repo inventory
   spannercg status --repo inventory
   ```

   Every read command accepts `--repo`: `query`, `node`, `callers`, `callees`, `impact`, `files`, and `affected` all answer from any repo on the instance the same way.

**Note:** Repo names match leniently. Any unambiguous fragment works, and an unknown name returns the list of repos that exist.

## Search code in the dashboard

To browse a codebase yourself, without phrasing anything as a question, start the dashboard:

```bash
spannercg status --dashboard
```

Open the printed URL, `http://127.0.0.1:7317/`, and pick a repo.

![Code search in the SpannerCG dashboard, showing the call-chain graph for a searched symbol](assets/dashboard-code-search.png)

- Type a symbol name in the search box. Autocomplete suggests symbols as you type, and results show source snippets from the graph.
- Click a result to open the full file at the match.
- Open the **Graph** tab to see the symbol's call chain as a diagram, with arrows from caller to callee. Right-click a caller to expand one more level of callers, and click any node to open its file.

The dashboard reads the same graphs your agent reads, so it's also a direct way to see what the agent sees. It's only reachable from your own machine.

## Verify your setup

Run these checks in order. Each one isolates a different part of the chain.

1. Confirm that this machine can reach the instance:

   ```bash
   spannercg repos
   ```

   A repo list means your credentials and network are fine. An error here is a connection problem; see [Troubleshoot](#troubleshoot).

2. Confirm that the graph answers:

   ```bash
   spannercg explore "how does checkout work"
   ```

   Source blocks in the output mean the graph side works end to end. Any remaining problem is agent wiring.

3. Confirm that the agent uses it. Ask a flow question in your agent and watch the tool calls for `spannercg_explore`. In Claude Code, the `/mcp` command also lists the server as connected.

## Troubleshoot

### The agent never calls `spannercg_explore`

In order of likelihood:

1. The session is older than the install. Restart the agent.
2. The agent needs a nudge. Say "use spannercg" once; it sticks for the session.
3. The agent isn't configured. Run `spannercg install` and check that the agent is listed as configured.

### Tool calls fail with a credentials error

Your Google Cloud sign-in expired. Sign in again:

```bash
gcloud auth application-default login
```

### `Your account can't read … on instance …`

You're missing the reader role. Ask your platform team for `roles/spanner.databaseReader` on the instance.

### The agent reads files one by one in a repo that should be indexed

Run `spannercg repos` and check that the repo is listed. If it's missing, ask your platform team to onboard it. If it's listed, check that your checkout carries the repo's identity: a committed `repoId` in `spannercg.json`, or a git origin that matches the indexed name. Cloud coordinates come from your machine's `spannercg connect` settings, never from the repo.

### Answers describe code that has changed

The graph is as fresh as its last build. Check the indexed commit with `spannercg repos`, and ask your platform team to sync the repo. Most teams sync automatically on merge.

### The dashboard can't reach the remote codebase knowledge

Same causes as the first two checks in [Verify your setup](#verify-your-setup): expired credentials, network or VPN, or a missing reader role (or for local Spanner Omni, a stopped `spannercg-omni` Docker container).

### `Could not connect to local Spanner Omni (omni @ localhost:15000) (ECONNREFUSED)`

If this machine is configured for local Spanner Omni (`backend: 'omni'`), verify that the local container is running (`docker ps`) or start it with `docker start spannercg-omni` (see [Run locally with Spanner Omni instead of Cloud Spanner](README.md#run-locally-with-spanner-omni-instead-of-cloud-spanner)). If `Database "…" is missing on local Spanner Omni` appears after a container recreation, the previous container was started without `-v spannercg-omni:/spanner`; re-run `spannercg setup --backend omni` and `spannercg index`.

### Background helper processes accumulate

SpannerCG keeps a small helper process per project so answers are fast. Helpers exit on their own when idle. To list or stop them, run:

```bash
spannercg daemon
```

## Reference

| Option | Commands | Purpose |
|---|---|---|
| `--target IDS`, `--location WHERE`, `--yes` | `install`, `uninstall` | Choose agents, choose global or per-repo scope, skip prompts. |
| `--print-config ID` | `install` | Print an agent's configuration block without writing files. |
| `--no-permissions` | `install` | Skip the auto-allow permission list (Claude Code only). |
| `--repo NAME` | `explore`, `status`, `query`, `node`, `callers`, `callees`, `impact`, `files`, `affected` | Query another repo on the instance, no checkout needed. |
| `--json` | `repos`, `status`, `query` | Machine-readable output. |
| `SPANNERCG_MCP_TOOLS` | environment | Expose more MCP tools to agents, such as `explore,node,search,callers`. The default is `explore` only. |

Your connection settings live in `~/.config/spannercg/config.json` (`%APPDATA%\spannercg` on Windows). The file holds coordinates only; credentials stay with gcloud.

## What's next

- For the platform-team side, see [Manage repos on the shared instance](repo-management.md).
- To get started from zero, see the [quick start](README.md#get-started).
