# Showing AgentGuard to someone

`agentguard demo` needs no setup, no config and no network. It works in a
temporary folder and deletes it when you quit. The agent and its tools are
scripted and nothing they ask for is really done. The scanner, lockfile,
firewall, dashboard and audit log are the real ones. Say so if you're asked.

Before you start: run it once, make the terminal font large, and put the
terminal and the browser side by side.

## The walkthrough

| Step | What they see | What to say |
|---|---|---|
| 1. Scan | `CLAUDE.md` hides an instruction in invisible characters, and a hook runs a remote script when a session starts | "This file looks normal in an editor and on GitHub. The model reads the hidden part." |
| 2. Lock | A pull request bumps an MCP server and edits `CLAUDE.md`; the check fails | "It's `package-lock.json` for what your agents are told. This runs in CI." |
| 3. Firewall | A tricked agent goes for an SSH key, tries to post an AWS key and tries to install a script. All three are blocked | "The scan can't help once an agent is talked into something. This can." |
| 3b. Approval | The last call waits in the dashboard | Hand over the mouse and let them click **Approve** or **Reject**. The terminal reacts at once. |

Then open **Audit log** (the AWS key is masked there too) and **Policy** (six
short rules). Press Enter in the terminal to run the agent again, for example
to show Reject after Approve. Ctrl-C quits.

`agentguard demo --auto` runs without pauses and approves the held call by
itself. `--no-open` prints the dashboard link instead of opening a browser.

## On their own project

The strongest follow-up, and it only reads files:

```bash
agentguard preflight ~/src/their-repo
agentguard discover          # agents and MCP servers on this machine
```

`discover` lists the names and paths of their setup, so let them decide
whether to share that screen.

## Questions you'll get

- **Does anything leave my machine?** No.
- **What does it work with?** The scanner reads files for Claude Code, Cursor,
  Codex, Copilot, Windsurf, VS Code and others. The firewall works with any app that
  starts MCP servers over stdio.
- **Does it see an agent's built-in tools?** No. The firewall sees MCP calls
  only. An agent's own shell or file tools don't pass through it.
- **Can it be bypassed?** The rules match patterns, so treat them as one
  layer. Deny by default and allow only what you need.
- **Is it finished?** It's pre-1.0. See the current limits in the
  [README](../README.md#current-limits).
