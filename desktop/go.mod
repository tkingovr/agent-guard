module github.com/tkingovr/agent-guard/desktop

go 1.25.5

require (
	github.com/tkingovr/agent-guard v0.0.0
	github.com/wailsapp/wails/v2 v2.10.2
)

// The desktop app always builds against the scanner in this repository.
replace github.com/tkingovr/agent-guard => ../
