// Command demo-owner emulates local human approval for the synthetic demo.
// It stores a disposable signing key under OS temp, never in the broker,
// and writes a 30-second one-use authorization to a private file.
package main

import (
	"flag"
	"fmt"
	"log"

	"github.com/surya-gorla/devicebridge/internal/demoowner"
)

func main() {
	action := flag.String("action", "", "init or approve")
	dir := flag.String("owner-dir", "", "absolute temporary demo-owner key folder")
	root := flag.String("root", "", "absolute synthetic device fixture folder")
	op := flag.String("operation", "read", "read or list")
	path := flag.String("path", "hello.txt", "exact path being approved")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected arguments")
	}
	switch *action {
	case "init":
		if *root != "" || *dir != "" {
			log.Fatal("init must not specify a device fixture or existing owner keys")
		}
		newDir, err := demoowner.CreateOwner()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(newDir)
	case "approve":
		if *dir == "" || *root == "" {
			log.Fatal("approve requires -owner-dir and -root")
		}
		out, err := demoowner.IssueToFile(*dir, *root, *op, *path)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(out)
	default:
		log.Fatal("-action init|approve is required")
	}
}
