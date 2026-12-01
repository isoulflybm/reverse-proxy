package main

import (
	"flag"
	"fmt"
	"log"
	"time"

	"reverse/internal/client"
	"reverse/internal/version"
)

func main() {
	serverURL := flag.String("server", version.DefaultServerURL, "tunnel server URL (ws:// or wss://)")
	token := flag.String("token", "", "tunnel access token")
	local := flag.String("local", "http://127.0.0.1:3000", "local HTTP application URL")
	insecure := flag.Bool("insecure", false, "skip TLS certificate verification (prototype only)")
	timeout := flag.Duration("timeout", 30*time.Second, "request timeout")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String())
		return
	}

	if *token == "" {
		log.Fatal("-token is required")
	}
	cfg := client.Config{
		ServerURL:      *serverURL,
		Token:          *token,
		LocalURL:       *local,
		Insecure:       *insecure,
		RequestTimeout: *timeout,
	}
	log.Fatal(client.Run(cfg))
}
