// Command receiver runs the in-memory reference webhook receiver, so the
// conformance command and your own tests have something to talk to.
//
//	go run ./examples/webhook/cmd/receiver -listen 127.0.0.1:8080
//	dnsweaver webhook conformance --url http://127.0.0.1:8080
//
// It forgets everything when it stops. It is a reference for the contract, not
// a DNS server.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "address to listen on")
	authHeader := flag.String("auth-header", "", "header name that carries the credential (optional)")
	authTokenFile := flag.String("auth-token-file", "", "file holding the header value (required with --auth-header)")
	protocol1 := flag.Bool("protocol1", false, "serve only protocol 1, as a 3.x receiver does")
	flag.Parse()

	token, err := readToken(*authHeader, *authTokenFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	handler := example.NewHandlerV2(*authHeader, token)
	if *protocol1 {
		handler = example.NewHandler(*authHeader, token)
	}

	server := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	log.Printf("reference webhook receiver listening on %s", *listen)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func readToken(header, file string) (string, error) {
	switch {
	case header == "" && file == "":
		return "", nil
	case header == "" || file == "":
		return "", errors.New("--auth-header and --auth-token-file go together")
	}
	content, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("reading the auth token file: %w", err)
	}
	return strings.TrimSpace(string(content)), nil
}
