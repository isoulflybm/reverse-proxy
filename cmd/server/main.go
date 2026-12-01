package main

import (
	"flag"
	"fmt"
	"log"
	"time"

	"reverse/internal/server"
	"reverse/internal/store"
	"reverse/internal/version"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "public listen address")
	maxBody := flag.Int64("max-body", 10<<20, "maximum request/response body size in bytes")
	timeout := flag.Duration("timeout", 30*time.Second, "request timeout")
	dbPath := flag.String("db", "", "SQLite database path (enables auth and dashboard)")
	publicURL := flag.String("public-url", "https://hosto.sytes.net", "public base URL for dashboard links")
	clientBinary := flag.String("client-binary", "/home/reverse/bin/client", "client binary offered for download")
	allowAnyToken := flag.Bool("allow-any-token", false, "accept tokens not in DB (dev only)")
	publicIP := flag.String("public-ip", "107.174.204.213", "IP used for port-mode URLs")
	portStart := flag.Int("port-range-start", 20000, "first port for port-mode tunnels")
	portEnd := flag.Int("port-range-end", 20100, "last port for port-mode tunnels")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String())
		return
	}

	cfg := server.Config{
		Addr:           *addr,
		MaxBodyBytes:   *maxBody,
		RequestTimeout: *timeout,
		PublicBaseURL:  *publicURL,
		PublicIP:       *publicIP,
		ClientBinary:   *clientBinary,
		AllowAnyToken:  *allowAnyToken,
		PortRangeStart: *portStart,
		PortRangeEnd:   *portEnd,
	}

	if *dbPath != "" {
		st, err := store.Open(*dbPath)
		if err != nil {
			log.Fatalf("open database: %v", err)
		}
		defer st.Close()
		cfg.Store = st
		log.Printf("database: %s", *dbPath)
	}

	log.Printf("reverse server listening on %s", cfg.Addr)
	log.Fatal(server.New(cfg).Run())
}
