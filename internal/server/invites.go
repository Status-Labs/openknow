package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Status-Labs/openknow/internal/api"
)

// Adding a person to a trace takes three steps: the owner invites them, they sign
// in and accept, and the owner approves. Only then can they read it. Traces owned
// by bots skip this, because a bot can't sign in to approve anyone.

var errNotAccepted = errors.New("not accepted yet")

// invitesPerHour caps the invitation emails one owner can cause.
const invitesPerHour = 30

const inviteCols = `email, accepted_at IS NOT NULL, emailed`

func scanInvite(r pgx.CollectableRow) (api.Invite, error) {
	var i api.Invite
	err := r.Scan(&i.Email, &i.Accepted, &i.Emailed)
	return i, err
}

// Invites lists the people who can't read a trace yet, those waiting for approval
// first. Callers check access.
func (d *DB) Invites(ctx context.Context, id string) ([]api.Invite, error) {
	rows, err := d.pool.Query(ctx, `SELECT `+inviteCols+` FROM invites WHERE trace_id = $1
		ORDER BY accepted_at IS NULL, email`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanInvite)
}

// pendingInvite is an invitation as the person who has to act on it sees it.
type pendingInvite struct {
	TraceID  string
	Owner    string
	Email    string
	Title    string // only for the owner
	Accepted bool
	Mine     bool // the viewer owns the trace
}

const pendingSelect = `SELECT t.id, t.owner_email, i.email, CASE WHEN t.owner_email = $1 THEN t.title ELSE '' END,
	i.accepted_at IS NOT NULL, t.owner_email = $1
	FROM invites i JOIN traces t ON t.id = i.trace_id
	WHERE t.revoked_at IS NULL AND t.current_rev > 0 `

// InviteFor returns email's invitation to a trace, without anything about the trace
// itself: they can't read it yet.
func (d *DB) InviteFor(ctx context.Context, id, email string) (*pendingInvite, error) {
	rows, err := d.pool.Query(ctx, pendingSelect+`AND i.email = $1 AND t.id = $2`, email, id)
	if err != nil {
		return nil, err
	}
	p, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[pendingInvite])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	return &p, err
}

// PendingInvites lists email's own invitations, and the people waiting for email's approval.
func (d *DB) PendingInvites(ctx context.Context, email string) ([]pendingInvite, error) {
	rows, err := d.pool.Query(ctx, pendingSelect+`AND (i.email = $1 OR t.owner_email = $1 AND i.accepted_at IS NOT NULL)
		ORDER BY i.created_at DESC LIMIT 100`, email)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[pendingInvite])
}

// AcceptInvite records that email accepted, and returns the trace's owner if this is
// the first time.
func (d *DB) AcceptInvite(ctx context.Context, id, email string) (owner string, err error) {
	err = d.pool.QueryRow(ctx, `UPDATE invites i SET accepted_at = now() FROM traces t
		WHERE t.id = i.trace_id AND i.trace_id = $1 AND i.email = $2 AND i.accepted_at IS NULL AND t.revoked_at IS NULL
		RETURNING t.owner_email`, id, email).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errNotFound
	}
	return owner, err
}

// handleAccept accepts the signed-in person's invitation and tells the owner.
func (s *Server) handleAccept(w http.ResponseWriter, r *http.Request, sess *session) {
	page := "/t/" + r.PathValue("id")
	if sess == nil {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(page), http.StatusSeeOther)
		return
	}
	owner, err := s.db.AcceptInvite(r.Context(), r.PathValue("id"), sess.Email)
	if err != nil && !errors.Is(err, errNotFound) {
		s.log.Error("accept invite", "err", err)
		s.errorPage(w, r, sess, http.StatusInternalServerError, "Something went wrong", "Please try again in a moment.")
		return
	}
	if err == nil {
		s.sendAll(r.Context(), []string{owner}, sess.Email+" accepted your invitation on OpenKnow",
			sess.Email+" wants to read the session you invited them to. They can't read it until you approve:\n\n"+
				s.url(page)+"\n\nIf you didn't mean to invite them, choose Remove there.\n", nil)
	}
	// Accepted before, or no longer invited: the page says which.
	http.Redirect(w, r, page, http.StatusSeeOther)
}

// notifyAccess emails people whose access just changed: new invitees, and those approved.
func (s *Server) notifyAccess(ctx context.Context, id, owner string, a *traceAccess) {
	link := s.url("/t/" + id)
	var invited []string
	for _, email := range a.newInvites {
		if s.inviteLimit.allow(owner, s.now()) {
			invited = append(invited, email)
		}
	}
	// The email doesn't say what the session is about, in case the address is wrong.
	s.sendAll(ctx, invited, owner+" invited you to read a session on OpenKnow",
		owner+" wants to share a coding session with you. To accept, open this link and sign in with this email address:\n\n"+
			link+"\n\nYou can read it once "+owner+" approves.\n"+
			"If you don't know them, you can ignore this email.\n",
		func(email string) {
			if _, err := s.db.pool.Exec(ctx, `UPDATE invites SET emailed = true WHERE trace_id = $1 AND email = $2`, id, email); err != nil {
				s.log.Error("record invite email", "err", err)
			}
			for i := range a.Invites {
				if a.Invites[i].Email == email {
					a.Invites[i].Emailed = true
				}
			}
		})
	s.sendAll(ctx, a.approved, "You can now read a session on OpenKnow",
		owner+" approved you. Open the session here, signed in with this email address:\n\n"+link+"\n", nil)
}

// sendAll emails everyone in to, a few at a time, and waits. Failures are logged:
// the change they're about has been made, and the pages show it. sent is called for
// each email that went out, one at a time.
func (s *Server) sendAll(ctx context.Context, to []string, subject, text string, sent func(email string)) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	slots := make(chan struct{}, 5)
	for _, email := range to {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			if err := s.mailer.Send(ctx, email, subject, text); err != nil {
				s.log.Error("send email", "subject", "access", "err", err)
				return
			}
			if sent != nil {
				mu.Lock()
				defer mu.Unlock()
				sent(email)
			}
		})
	}
	wg.Wait()
}
