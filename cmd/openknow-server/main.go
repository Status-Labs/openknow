// Command openknow-server runs the OpenKnow API and web pages.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Status-Labs/openknow/internal/redact"
	"github.com/Status-Labs/openknow/internal/server"
)

const usage = `openknow-server: OpenKnow API and web pages

Usage:
  openknow-server serve                          run the server (default)
  openknow-server migrate                        apply database migrations and exit
  openknow-server user add EMAIL [--role ROLE]   create or update a user (role: member, guest, admin)
  openknow-server user add EMAIL --bot           create a bot (member by default) and print an API token
  openknow-server user list                      list users with their trace counts
  openknow-server purge TRACE_ID [--yes]         delete a trace's content for good (e.g. a leaked secret)
  openknow-server move-objects [--yes]           list files stored under old names; --yes moves them
  openknow-server clean [--names FILE] [--yes]   list what today's redaction would remove from stored
                                                 sessions; --yes removes it for good. FILE has names
                                                 to replace, one per line (- for standard input)
  openknow-server healthcheck                    exit 0 if the local server is ready (for containers)

Environment (a ./.env file is loaded if present; real env vars win):
  DATABASE_URL           Postgres URL (dev default: the docker compose database)
  Trace storage, one of:
  OPENKNOW_STORAGE_DIR   a local directory
  OPENKNOW_BUCKET        a bucket on any S3-compatible store, with AWS_ACCESS_KEY_ID,
                         AWS_SECRET_ACCESS_KEY, AWS_ENDPOINT_URL_S3 and AWS_REGION
  OPENKNOW_S3_PATH_STYLE 1 for stores that need the bucket in the URL path

  OPENKNOW_BASE_URL      public URL (default http://localhost:8484)
  OPENKNOW_ADDR          listen address (default 127.0.0.1:8484)
  OPENKNOW_SMTP_URL      smtp://user:pass@host:587 (STARTTLS) or smtps://…:465
  OPENKNOW_SMTP_FROM     sender address
  OPENKNOW_TRUST_PROXY   1 when behind a reverse proxy (uses X-Forwarded-For)
`

const devDatabaseURL = "postgres://openknow:openknow-dev-only@127.0.0.1:5433/openknow?sslmode=disable"

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := loadDotEnv(".env"); err != nil {
		log.Error("read .env", "err", err)
		os.Exit(1)
	}
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch cmd {
	case "serve":
		err = serve(ctx, log)
	case "migrate":
		err = withDB(ctx, func(db *server.DB) error { return nil })
		if err == nil {
			fmt.Println("migrations applied")
		}
	case "user":
		err = userCmd(ctx, args)
	case "purge":
		err = purgeCmd(ctx, args)
	case "move-objects":
		err = moveObjectsCmd(ctx, args)
	case "clean":
		err = cleanCmd(ctx, args)
	case "healthcheck":
		err = healthcheck(ctx)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		err = fmt.Errorf("unknown command %q\n\n%s", cmd, usage)
	}
	if err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
}

func baseURL() (*url.URL, error) {
	raw := os.Getenv("OPENKNOW_BASE_URL")
	if raw == "" {
		raw = "http://localhost:8484"
	}
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("OPENKNOW_BASE_URL must be an absolute http(s) URL, got %q", raw)
	}
	return u, nil
}

func databaseURL() (string, error) {
	if v := os.Getenv("DATABASE_URL"); v != "" {
		return v, nil
	}
	u, err := baseURL()
	if err != nil {
		return "", err
	}
	if (server.Config{BaseURL: u}).Dev() {
		return devDatabaseURL, nil
	}
	return "", errors.New("DATABASE_URL is required")
}

func listenAddr() string {
	if v := os.Getenv("OPENKNOW_ADDR"); v != "" {
		return v
	}
	return "127.0.0.1:8484"
}

// openObjects opens the configured trace storage and describes where it is.
func openObjects(ctx context.Context) (server.Objects, string, error) {
	dir, bucket := os.Getenv("OPENKNOW_STORAGE_DIR"), os.Getenv("OPENKNOW_BUCKET")
	switch {
	case dir != "" && bucket != "":
		return nil, "", errors.New("set only one of OPENKNOW_STORAGE_DIR and OPENKNOW_BUCKET")
	case dir != "":
		o, err := server.NewDiskObjects(dir)
		return o, dir, err
	case bucket != "":
		o, err := server.NewS3Objects(ctx, bucket, os.Getenv("OPENKNOW_S3_PATH_STYLE") == "1")
		return o, "bucket " + bucket, err
	}
	return nil, "", errors.New("OPENKNOW_STORAGE_DIR or OPENKNOW_BUCKET is required")
}

// healthcheck asks the server on this machine whether it is ready.
func healthcheck(ctx context.Context) error {
	host, port, err := net.SplitHostPort(listenAddr())
	if err != nil {
		return fmt.Errorf("OPENKNOW_ADDR: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+"/readyz", nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready: %s", res.Status)
	}
	return nil
}

// withDB connects, migrates, and runs f.
func withDB(ctx context.Context, f func(*server.DB) error) error {
	dsn, err := databaseURL()
	if err != nil {
		return err
	}
	db, err := server.OpenDB(ctx, dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	return f(db)
}

func userCmd(ctx context.Context, args []string) error {
	if len(args) == 1 && args[0] == "list" {
		return withDB(ctx, func(db *server.DB) error {
			users, err := db.ListUsers(ctx)
			if err != nil {
				return err
			}
			for _, u := range users {
				last := "-"
				if u.LastShare != nil {
					last = u.LastShare.Format("2006-01-02")
				}
				kind := ""
				if u.Kind == server.KindBot {
					kind = "bot"
				}
				fmt.Printf("%-36s %-7s %-4s %4d traces  last %s\n", u.Email, u.Role, kind, u.Traces, last)
			}
			return nil
		})
	}
	if len(args) < 2 || args[0] != "add" {
		return errors.New("usage: openknow-server user add EMAIL [--role member|guest|admin] [--bot] | user list")
	}
	email := strings.ToLower(strings.TrimSpace(args[1]))
	fs := flag.NewFlagSet("user add", flag.ContinueOnError)
	role := fs.String("role", server.RoleMember, "member, guest or admin")
	bot := fs.Bool("bot", false, "create a bot user and print an API token for it")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	switch *role {
	case server.RoleMember, server.RoleGuest, server.RoleAdmin:
	default:
		return fmt.Errorf("unknown role %q", *role)
	}
	if !strings.Contains(email, "@") {
		return fmt.Errorf("not an email address: %q", email)
	}
	kind := server.KindPerson
	if *bot {
		kind = server.KindBot
	}
	return withDB(ctx, func(db *server.DB) error {
		if err := db.SetUser(ctx, email, *role, kind); err != nil {
			return err
		}
		if !*bot {
			fmt.Printf("%s is now %s\n", email, *role)
			return nil
		}
		token, err := server.NewAPIToken(ctx, db, email, "bot")
		if err != nil {
			return err
		}
		fmt.Printf("%s is now a bot (%s). Its API token, shown once:\n\n  %s\n\n", email, *role, token)
		fmt.Println("Give it to the bot as OPENKNOW_TOKEN (with OPENKNOW_SERVER). Bots can't sign in on the web.")
		return nil
	})
}

func moveObjectsCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("move-objects", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "move them, instead of only listing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	objects, where, err := openObjects(ctx)
	if err != nil {
		return err
	}
	return withDB(ctx, func(db *server.DB) error {
		moves, err := db.OldObjects(ctx)
		if err != nil {
			return err
		}
		for _, m := range moves {
			fmt.Printf("%s\n  -> %s\n", m.From, m.To)
			if *yes {
				if err := server.MoveObject(ctx, db, objects, m); err != nil {
					return err
				}
			}
		}
		if *yes {
			fmt.Printf("Moved %d files in %s\n", len(moves), where)
		} else {
			fmt.Printf("%d files in %s would move. Run again with --yes to move them.\n", len(moves), where)
		}
		return nil
	})
}

func cleanCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("clean", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "clean them, instead of only listing")
	names := fs.String("names", "", "file with names to replace, one per line (- for standard input)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	known, err := readNames(*names)
	if err != nil {
		return err
	}
	objects, where, err := openObjects(ctx)
	if err != nil {
		return err
	}
	return withDB(ctx, func(db *server.DB) error {
		revs, err := db.StoredRevisions(ctx)
		if err != nil {
			return err
		}
		changed := 0
		for _, r := range revs {
			found, err := server.CleanRevision(ctx, db, objects, r, known, *yes)
			if err != nil {
				return fmt.Errorf("%s rev %d: %w", r.TraceID, r.Rev, err)
			}
			if len(found) == 0 {
				continue
			}
			changed++
			counts := map[string]int{}
			for _, f := range found {
				counts[f.Label] += max(f.Count, 1)
			}
			var parts []string
			for _, l := range slices.Sorted(maps.Keys(counts)) {
				parts = append(parts, fmt.Sprintf("%s ×%d", l, counts[l]))
			}
			fmt.Printf("%s rev %d: %s\n", r.TraceID, r.Rev, strings.Join(parts, ", "))
		}
		if *yes {
			fmt.Printf("Cleaned %d of %d stored versions in %s\n", changed, len(revs), where)
		} else {
			fmt.Printf("%d of %d stored versions in %s would be cleaned. Run again with --yes to clean them. It can't be undone.\n", changed, len(revs), where)
		}
		return nil
	})
}

func readNames(path string) ([]redact.Known, error) {
	if path == "" {
		return nil, nil
	}
	in := os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		in = f
	}
	var known []redact.Known
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		if n := strings.TrimSpace(sc.Text()); n != "" && !strings.HasPrefix(n, "#") {
			known = append(known, redact.Known{Kind: redact.KindName, Value: n})
		}
	}
	return known, sc.Err()
}

func purgeCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("purge", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	var id string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if id == "" {
		return errors.New("usage: openknow-server purge TRACE_ID [--yes]")
	}
	objects, where, err := openObjects(ctx)
	if err != nil {
		return err
	}
	if !*yes {
		fmt.Printf("Permanently delete every revision of trace %s from %s and unshare it? [y/N] ", id, where)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fmt.Println("Cancelled.")
			return nil
		}
	}
	return withDB(ctx, func(db *server.DB) error {
		n, err := server.PurgeTrace(ctx, db, objects, id)
		if err != nil {
			return err
		}
		fmt.Printf("Purged %d revision(s) of %s. The link now 404s and the session can't be re-shared.\n", n, id)
		return nil
	})
}

// openMailer returns the configured way to send sign-in links.
func openMailer(cfg server.Config, log *slog.Logger) (server.Mailer, error) {
	smtpURL, wemailURL := os.Getenv("OPENKNOW_SMTP_URL"), os.Getenv("OPENKNOW_WEMAIL_URL")
	switch {
	case smtpURL != "" && wemailURL != "":
		return nil, errors.New("set only one of OPENKNOW_SMTP_URL and OPENKNOW_WEMAIL_URL")
	case smtpURL != "":
		return server.NewSMTPMailer(smtpURL, os.Getenv("OPENKNOW_SMTP_FROM"))
	case wemailURL != "":
		return server.NewWeMailMailer(server.WeMailConfig{
			URL:          wemailURL,
			APIKey:       os.Getenv("OPENKNOW_WEMAIL_API_KEY"),
			InboxID:      os.Getenv("OPENKNOW_WEMAIL_INBOX_ID"),
			VercelBypass: os.Getenv("OPENKNOW_WEMAIL_VERCEL_BYPASS"),
		})
	case cfg.Dev():
		return server.DevMailer{Log: log}, nil
	}
	return nil, errors.New("OPENKNOW_SMTP_URL or OPENKNOW_WEMAIL_URL is required unless OPENKNOW_BASE_URL is localhost")
}

func serve(ctx context.Context, log *slog.Logger) error {
	base, err := baseURL()
	if err != nil {
		return err
	}
	cfg := server.Config{BaseURL: base, TrustProxy: os.Getenv("OPENKNOW_TRUST_PROXY") == "1"}

	objects, where, err := openObjects(ctx)
	if err != nil {
		return err
	}

	mailer, err := openMailer(cfg, log)
	if err != nil {
		return err
	}

	addr := listenAddr()

	return withDB(ctx, func(db *server.DB) error {
		s := server.New(cfg, db, objects, mailer, log)
		go s.RunCleanup(ctx)
		srv := &http.Server{
			Addr:              addr,
			Handler:           s.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       60 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    32 << 10,
		}
		errc := make(chan error, 1)
		go func() { errc <- srv.ListenAndServe() }()
		log.Info("openknow-server listening", "addr", addr, "base_url", base.String(), "storage", where, "dev", cfg.Dev())
		select {
		case err := <-errc:
			return err
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return srv.Shutdown(shutdownCtx)
		}
	})
}

// loadDotEnv sets KEY=VALUE lines from path that aren't already set.
func loadDotEnv(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
	return sc.Err()
}
