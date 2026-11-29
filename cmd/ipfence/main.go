// Command ipfence is a local intrusion prevention daemon and its command line.
package main

import (
	"context"
	"os"

	"ipfence/internal/cli"
)

func main() {
	os.Exit(cli.Run(context.Background(), cli.Env{}, os.Args[1:]))
}
