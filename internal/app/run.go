package app

import (
	"context"
	"log"
	"os"
	"os/signal"

	"github.com/razeevascx/gsc-mcp/internal/auth/desktop"
	"github.com/razeevascx/gsc-mcp/internal/transport"
)

func Run() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if os.Getenv("VERCEL") == "1" || os.Getenv("GSC_HTTP") == "1" {
		log.Fatal(serveHTTP())
	}
	client := desktop.ClientProvider(ctx)
	if err := transport.ServeStdio(ctx, client); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
