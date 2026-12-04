package main

import (
	"os"

	"github.com/termworks/besa/src/cmd"
)

var (
	version    = "0.3.0"
	commit     = "none"
	commitDate = "unknown"
)

func main() {
	cmd.Execute(version, commit, commitDate, os.Exit, os.Args[1:])
}
