package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/davidfeldi/passwd-page/internal/localfile"
	"github.com/davidfeldi/passwd-page/internal/sharing"
)

var version = "dev"

const usageText = `passwd — zero-knowledge ephemeral secret sharing

Usage:
  passwd <command> [options]

Commands:
  create    Encrypt a secret and upload it, printing a one-time link
  get       Fetch and decrypt a secret from a passwd.page link
  revoke    Cancel future retrievals with a private receipt
  version   Print the client version
  help      Show this help (also: -h, --help)

Run "passwd <command> --help" for command-specific options.

Environment:
  PASSWD_SERVER   Server URL (default: https://passwd.page)

Examples:
  passwd create "my secret"
  echo "$API_KEY" | passwd create --type api_key --ttl 5m
  passwd create --file .env --type env_file
  passwd get "https://passwd.page/s/abc123#key"
`

const createUsageText = `passwd create — encrypt a secret and upload it, printing a one-time link

Usage:
  passwd create [secret] [options]
  echo "secret" | passwd create [options]

The secret is read from (in order): a positional argument, --file, or stdin.
Encryption happens locally; the server never sees the key or plaintext.

Options:
  -t, --ttl <dur>     Time to live: 5m, 15m, 1h, 24h, 7d, 30d (default: 24h)
      --type <type>   Semantic hint: text, file, postgres_url, api_key, ssh_key,
                      env_file, jwt, oauth_token (default: text)
  -f, --file <path>   Read the secret from a file (max 1 MiB)
      --binary        Read stdin as a file, even when valid UTF-8
  -b, --burn          Burn after reading — destroy on first view (default: on)
      --no-burn       Keep readable until it expires
      --receipt <path> Save a private cancellation receipt to a new file
                       Older servers may only return the recipient link
      --legacy        Create for older servers (older readers can lose file data)
  -s, --server <url>  Override the server URL (default: $PASSWD_SERVER)
  -h, --help          Show this help

Examples:
  passwd create "sk_live_..." --type api_key --ttl 5m
  passwd create --file ./creds.txt
  echo "$DATABASE_URL" | passwd create --type postgres_url --no-burn
`

const getUsageText = `passwd get — fetch and decrypt a secret from a passwd.page link

Usage:
  passwd get [url|-] [options]
  printf '%s\n' "$LINK" | passwd get --output secret.bin

Read the link from stdin to keep it out of command history and process listings.
The decryption key is read from the URL fragment (after #) and never sent to
the server. For non-text secrets a "# type: <type>" hint is printed to stderr,
so plain redirection (passwd get ... > file) stays clean. Files and legacy
links require --output or redirection because legacy links can contain bytes.

Options:
  -o, --output <path> Save bytes to a new, private file (- for stdout)
      --raw           Preserve legacy browser file JSON on export
  -s, --server <url>  Override the server URL (default: derived from the link)
  -h, --help          Show this help

Examples:
  passwd get "https://passwd.page/s/abc123#kG7..."
  passwd get "https://passwd.page/s/abc123#kG7..." > secret.txt
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usageText)
		return nil
	}

	switch args[0] {
	case "help", "-h", "--help":
		fmt.Print(usageText)
		return nil
	case "version", "-v", "--version":
		fmt.Println(version)
		return nil
	case "create":
		return runCreate(args[1:])
	case "get":
		return runGet(args[1:])
	case "revoke":
		return runRevoke(args[1:])
	default:
		return fmt.Errorf("unknown command\nrun \"passwd help\" for usage")
	}
}

func runCreate(args []string) error {
	var opts sharing.Options
	var p sharing.Payload
	var filePath, receiptPath string
	var binary bool
	var positional []string
	// Accept options on either side of the positional secret.
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; arg {
		case "-h", "--help":
			fmt.Print(createUsageText)
			return nil
		case "--ttl", "-t", "--server", "-s", "--file", "-f", "--type", "--receipt":
			i++
			if i == len(args) || args[i] == "" {
				return fmt.Errorf("%s requires a value", arg)
			}
			switch arg {
			case "--ttl", "-t":
				opts.TTL = args[i]
			case "--server", "-s":
				opts.Server = args[i]
			case "--file", "-f":
				filePath = args[i]
			case "--type":
				p.Type = args[i]
			case "--receipt":
				if receiptPath != "" || args[i] == "-" {
					return fmt.Errorf("provide one file path for --receipt")
				}
				receiptPath = args[i]
			}
		case "--binary":
			binary = true
		case "--burn", "-b":
			opts.Reusable = false
		case "--no-burn":
			opts.Reusable = true
		case "--legacy":
			opts.Version = "legacy"
		default:
			if strings.HasPrefix(arg, "-") {
				return fmt.Errorf("unknown flag (run \"passwd create --help\")")
			}
			positional = append(positional, arg)
		}
	}

	if receiptPath != "" && opts.Version == "legacy" {
		return fmt.Errorf("legacy links do not support cancellation receipts")
	}
	if binary && (len(positional) != 0 || filePath != "") {
		return fmt.Errorf("--binary requires stdin")
	}
	var err error
	switch {
	case len(positional) > 0:
		fmt.Fprintln(os.Stderr, "warning: a positional secret is visible in process listings; prefer stdin or --file")
		p.Data = []byte(strings.Join(positional, " "))
	case filePath != "":
		f, openErr := os.Open(filePath)
		if openErr != nil {
			return fmt.Errorf("cannot open input file")
		}
		defer f.Close()
		p.File = true
		p.Name = filepath.Base(filePath)
		p.Data, err = sharing.ReadBounded(f)
	default:
		if terminal(os.Stdin) {
			return fmt.Errorf("pass a secret via stdin or --file")
		}
		p.Data, err = sharing.ReadBounded(os.Stdin)
		p.File = binary || !utf8.Valid(p.Data)
	}
	if err != nil {
		return err
	}
	if opts.Version == "legacy" {
		fmt.Fprintln(os.Stderr, "warning: legacy mode exposes the type hint to the server. Older clients can lose file data. Use an updated reader")
	}
	var dst *localfile.Destination
	if receiptPath != "" {
		dst, err = localfile.Reserve(receiptPath)
		if err != nil {
			return fmt.Errorf("cannot reserve receipt file (choose a new, writable path)")
		}
		defer dst.Cleanup()
	}
	result, err := sharing.Create(context.Background(), p, opts)
	if err != nil {
		return err
	}
	if dst != nil {
		if err := result.SaveReceipt(dst); err != nil {
			fmt.Fprintln(os.Stderr, "warning:", err)
		}
	}
	_, err = fmt.Println(result.URL)
	return err
}

func terminal(file *os.File) bool {
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// Avoid spending an ambiguous link if stdout cannot be checked or is a terminal.
func byteSink(file *os.File) bool {
	info, err := file.Stat()
	return err == nil && (info.Mode().IsRegular() || info.Mode()&(os.ModeNamedPipe|os.ModeSocket) != 0)
}

func runGet(args []string) error {
	var policy sharing.OriginPolicy
	var raw, output string
	var original bool
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; arg {
		case "-h", "--help":
			io.WriteString(os.Stdout, getUsageText)
			return nil
		case "--raw":
			original = true
		case "--server", "-s", "--output", "-o":
			i++
			if i == len(args) || args[i] == "" {
				return fmt.Errorf("%s requires a value", arg)
			}
			if arg == "--server" || arg == "-s" {
				policy.Server = args[i]
			} else {
				output = args[i]
			}
		default:
			if raw != "" || arg == "" || (arg != "-" && strings.HasPrefix(arg, "-")) {
				return fmt.Errorf("usage: passwd get [url|-] [options]")
			}
			raw = arg
		}
	}
	if raw == "" || raw == "-" {
		if terminal(os.Stdin) {
			return fmt.Errorf("provide a share link or pipe it to stdin")
		}
		const maxLink = 4096
		line, err := io.ReadAll(io.LimitReader(os.Stdin, maxLink+1))
		if err != nil || len(line) > maxLink {
			return sharing.ErrInvalidLink
		}
		raw = strings.TrimSpace(string(line))
	}
	desc, err := sharing.Inspect(raw, policy)
	if err != nil {
		return err
	}
	if !desc.KnownText() && !byteSink(os.Stdout) && (output == "" || output == "-") {
		return fmt.Errorf("use --output or redirect stdout for files and legacy links")
	}

	// Reserve the destination before consuming a one-time share. Never use
	// the sender's filename as a local path or overwrite an existing file.
	var dst *localfile.Destination
	if output != "" && output != "-" {
		dst, err = localfile.Reserve(output)
		if err != nil {
			return fmt.Errorf("cannot create output file (choose a new, writable path)")
		}
		defer dst.Cleanup()
	}
	p, err := sharing.Consume(context.Background(), desc)
	if err != nil {
		return err
	}
	if p.Type != "text" {
		fmt.Fprintf(os.Stderr, "# type: %s\n", p.Type)
	}
	data := p.Data
	if p.Original != nil && (original || output == "") {
		// Preserve legacy stdout behavior. Explicit export decodes the file.
		data = p.Original
	}
	if dst != nil {
		err = dst.Save(data)
	} else {
		_, err = os.Stdout.Write(data)
	}
	if err != nil {
		return fmt.Errorf("cannot write output (the share may already be consumed)")
	}
	return nil
}

const revokeUsageText = `passwd revoke --receipt <path> [--server <url>]

Cancel future retrievals. Existing copies cannot be recalled.
The receipt must match --server or PASSWD_SERVER (default https://passwd.page).
Keep the receipt private. Anyone with it can cancel the link.
`

func runRevoke(args []string) error {
	var path, server string
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; arg {
		case "-h", "--help":
			fmt.Print(revokeUsageText)
			return nil
		case "--receipt", "-s", "--server":
			i++
			if i == len(args) || args[i] == "" || args[i] == "-" {
				return fmt.Errorf("%s requires a value", arg)
			}
			if arg == "--receipt" {
				if path != "" {
					return fmt.Errorf("provide one file path for --receipt")
				}
				path = args[i]
			} else {
				server = args[i]
			}
		default:
			return fmt.Errorf("usage: passwd revoke --receipt <path> [--server <url>]")
		}
	}
	if path == "" {
		return fmt.Errorf("provide a cancellation receipt with --receipt <path>")
	}
	f, err := localfile.OpenRegular(path)
	if err != nil {
		return fmt.Errorf("cannot open receipt file")
	}
	defer f.Close()
	if err := sharing.Revoke(context.Background(), f, server); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Link revoked. Existing copies may still be available.")
	return nil
}
