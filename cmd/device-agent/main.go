// Command device-agent is a local-only, explicitly scoped read-only preview.
// No network listener, pairing, shell execution or background daemon is active.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"unicode/utf8"

	"github.com/surya-gorla/devicebridge/internal/agent"
)

func main() {
	root := flag.String("root", "", "explicit directory the operator authorizes")
	read := flag.String("read", "", "workspace-relative file to read")
	list := flag.String("list", "", "workspace-relative directory to list (use . for root)")
	flag.Parse()
	if *root == "" || (*read == "") == (*list == "") {
		fmt.Fprintln(os.Stderr, "usage: device-agent -root /absolute/workspace -read file.txt OR -list .")
		os.Exit(2)
	}
	files, err := agent.OpenFiles(*root, agent.DefaultMaxReadBytes, agent.DefaultMaxEntries)
	if err != nil {
		fail(err)
	}
	defer files.Close()
	if *read != "" {
		data, err := files.ReadFile(*read)
		if err != nil {
			fail(err)
		}
		if !utf8.Valid(data) {
			fail(fmt.Errorf("binary file is not supported by the text preview"))
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"type": "file", "path": *read, "content": string(data), "bytes": len(data)})
		return
	}
	entries, err := files.ListDir(*list)
	if err != nil {
		fail(err)
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"type": "directory", "path": *list, "entries": entries})
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "operation rejected:", err)
	os.Exit(1)
}
