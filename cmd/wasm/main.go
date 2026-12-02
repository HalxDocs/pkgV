//go:build js && wasm

// Command wasm is pkgV's browser entrypoint. It registers
// window.pkgvScanFiles(json) -> json, backed by internal/webui, so the
// scanner runs locally in any browser (including phones) with no
// filesystem, server, or install involved.
package main

import (
	"encoding/json"
	"syscall/js"

	"github.com/HalxDocs/pkgV/internal/webui"
)

func main() {
	js.Global().Set("pkgvScanFiles", js.FuncOf(func(this js.Value, args []js.Value) any {
		if len(args) == 0 {
			return "[]"
		}
		deep := len(args) > 1 && args[1].Truthy()
		var files []webui.FileInput
		if err := json.Unmarshal([]byte(args[0].String()), &files); err != nil {
			return "[]"
		}
		findings, err := webui.ScanFiles(files, deep)
		if err != nil {
			return "[]"
		}
		out, err := json.Marshal(findings)
		if err != nil {
			return "[]"
		}
		return string(out)
	}))
	js.Global().Set("pkgvReady", true)
	select {}
}
