// Command agentguard-desktop is the AgentGuard desktop app. It wraps the same
// scanning engine as the CLI (pkg/scan) in a native window built with Wails.
package main

import (
	"embed"
	"io/fs"
	"log"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend/src
var assets embed.FS

func main() {
	ui, err := fs.Sub(assets, "frontend/src")
	if err != nil {
		log.Fatal(err)
	}
	app := NewApp()
	err = wails.Run(&options.App{
		Title:            "AgentGuard",
		Width:            1200,
		Height:           800,
		MinWidth:         920,
		MinHeight:        600,
		BackgroundColour: &options.RGBA{R: 14, G: 16, B: 20, A: 255},
		AssetServer:      &assetserver.Options{Assets: ui},
		OnStartup:        app.startup,
		Bind:             []interface{}{app},
	})
	if err != nil {
		log.Fatal(err)
	}
}
