# AgentGuard Desktop

A native desktop app for AgentGuard's scanner, built with [Wails v2](https://wails.io)
on the same Go engine as the CLI (`pkg/scan`).

- **This machine** — inventories the agents, MCP servers and skills configured
  for your user (Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, Codex,
  Gemini CLI) and checks them.
- **Check a repository** — pick a folder and run `preflight` on it before you
  open it with a coding agent.
- **Rules** — every check the scanner runs.
- Export any report as JSON or SARIF.

Everything runs locally; nothing is executed and nothing leaves the machine.

## Run it

You need Go 1.25+ and the platform WebView (WebKitGTK on Linux; built in on
macOS and Windows). From the repository root:

```bash
make desktop && ./bin/agentguard-desktop
```

For live reload, or to package an app bundle, use the Wails CLI:

```bash
go install github.com/wailsapp/wails/v2/cmd/wails@latest
wails doctor          # checks the platform dependencies

cd desktop
wails dev -assetdir frontend/src   # live-reload development
wails build           # binary in desktop/build/bin/
```

The frontend is plain HTML, CSS and JavaScript in `frontend/src` — no npm
build step. All report content is rendered with `textContent` and the page
ships a strict Content-Security-Policy, because scanned files are
attacker-controlled.

## Layout

| File | Purpose |
|---|---|
| `main.go` | Window setup and asset embedding |
| `app.go` | Methods exposed to the UI (`Discover`, `Preflight`, `Rules`, `ExportReport`) |
| `frontend/src/` | UI |
