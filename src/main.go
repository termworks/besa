package main

import (
	"os"

	"github.com/termworks/secy/src/cmd"
)

var (
	version    = "0.1.0"
	commit     = "none"
	commitDate = "unknown"
)

func main() {
	cmd.Execute(version, commit, commitDate, os.Exit, os.Args[1:])
}
