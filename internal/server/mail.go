package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

// Mailer sends plain-text emails.
type Mailer interface {
	Send(ctx context.Context, to, subject, text string) error
}

const loginSubject = "Your OpenKnow sign-in link"

func loginText(link string) string {
	return "Sign in to OpenKnow:\n\n" + link + "\n\n" +
		"This link works once and expires in 15 minutes.\n" +
		"If you didn't ask to sign in, you can ignore this email.\n"
}

// DevMailer logs the email instead of sending it. It is only allowed when the
// server's base URL is localhost.
type DevMailer struct{ Log *slog.Logger }

func (m DevMailer) Send(_ context.Context, to, subject, text string) error {
	m.Log.Warn("dev mode: not emailed; configure OPENKNOW_SMTP_URL to send real email",
		"to", to, "subject", subject, "text", text)
	return nil
}

// SMTPMailer sends mail over SMTP with mandatory TLS: smtps:// uses implicit
// TLS (port 465), smtp:// requires STARTTLS (port 587).
type SMTPMailer struct {
	host, addr string
	implicit   bool
	auth       smtp.Auth
	from       string
}

// NewSMTPMailer parses smtp[s]://user:pass@host:port.
func NewSMTPMailer(rawURL, from string) (*SMTPMailer, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse OPENKNOW_SMTP_URL: %w", err)
	}
	if u.Scheme != "smtp" && u.Scheme != "smtps" {
		return nil, fmt.Errorf("OPENKNOW_SMTP_URL must start with smtp:// or smtps://")
	}
	if from == "" {
		return nil, fmt.Errorf("OPENKNOW_SMTP_FROM is required with OPENKNOW_SMTP_URL")
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = map[string]string{"smtp": "587", "smtps": "465"}[u.Scheme]
	}
	m := &SMTPMailer{host: host, addr: net.JoinHostPort(host, port), implicit: u.Scheme == "smtps", from: from}
	if u.User != nil {
		pass, _ := u.User.Password()
		m.auth = smtp.PlainAuth("", u.User.Username(), pass, host)
	}
	return m, nil
}

func (m *SMTPMailer) Send(ctx context.Context, to, subject, text string) error {
	if strings.ContainsAny(to+subject, "\r\n") {
		return errors.New("line break in an email header")
	}
	msg := strings.Join([]string{
		"From: OpenKnow <" + m.from + ">",
		"To: " + to,
		"Subject: " + subject,
		"Date: " + time.Now().UTC().Format(time.RFC1123Z),
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"",
		strings.ReplaceAll(text, "\n", "\r\n"),
	}, "\r\n")

	d := net.Dialer{Timeout: 15 * time.Second}
	tlsCfg := &tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	if m.implicit {
		conn, err = tls.DialWithDialer(&d, "tcp", m.addr, tlsCfg)
	} else {
		conn, err = d.DialContext(ctx, "tcp", m.addr)
	}
	if err != nil {
		return fmt.Errorf("connect to SMTP: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	c, err := smtp.NewClient(conn, m.host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("SMTP handshake: %w", err)
	}
	defer c.Close()
	if !m.implicit {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("SMTP server %s doesn't offer STARTTLS; refusing to send in plain text", m.host)
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("SMTP STARTTLS: %w", err)
		}
	}
	if m.auth != nil {
		if err := c.Auth(m.auth); err != nil {
			return fmt.Errorf("SMTP auth: %w", err)
		}
	}
	if err := c.Mail(m.from); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
