// hexu-mcp is the official read-only HEXU Model Context Protocol server.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/dvorinka/hexu/internal/mcp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "hexu-mcp:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := mcp.LoadConfig()
	if err != nil {
		return err
	}
	client := mcp.NewClient(cfg.Server, cfg.Token)
	return mcp.NewServerWithOptions(client, mcp.ServerOptions{EnableWrite: cfg.EnableWrite}).Serve(context.Background(), os.Stdin, os.Stdout)
}
