package server

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Status-Labs/openknow/internal/api"
	"github.com/Status-Labs/openknow/internal/trace"
)

func TestObjectKey(t *testing.T) {
	at := time.Date(2026, 12, 26, 23, 30, 0, 0, time.FixedZone("", -3600)) // already the 27th in UTC
	got := objectKey(&trace.Trace{Agent: "claude-code", Title: "Fix: the “login” page / ../redirect!"}, "Ab-_1", 2, "o'brien+ci@example.com", at)
	want := `^raw/sessions/date=2026-12-27/owner=o%27brien%2Bci@example\.com/claude-code\.fix-the-login-page-redirect\.Ab-_1\.r0002\.[A-Za-z0-9_-]+\.json$`
	if !regexp.MustCompile(want).MatchString(got) {
		t.Errorf("key %s", got)
	}
	if got := objectKey(&trace.Trace{Agent: trace.NoteAgent, NoteType: "bug", Title: "x"}, "id", 1, "a@x.com", at); !strings.HasPrefix(got, "raw/notes/date=2026-12-27/owner=a@x.com/bug.x.id.r0001.") {
		t.Errorf("note key %s", got)
	}
	if got := keyValue("a/../b@x.com"); strings.Contains(got, "/") {
		t.Errorf("a folder can escape: %s", got)
	}
	for in, want := range map[string]string{"": "untitled", "日本": "untitled", "--A--": "a"} {
		if got := slug(in); got != want {
			t.Errorf("slug(%q) = %q, want %q", in, got, want)
		}
	}
	if s := slug(strings.Repeat("ab ", 100)); len(s) > 48 {
		t.Errorf("slug is %d long", len(s))
	}
}

func TestMoveObjects(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	owner := e.member("owner@example.com")
	var id string
	for _, texts := range [][]string{{"one"}, {"one", "two"}} {
		res, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("s", texts...)})
		if err != nil {
			t.Fatal(err)
		}
		id = res.ID
	}
	if old, err := e.db.OldObjects(ctx); err != nil || len(old) != 0 {
		t.Fatalf("new uploads use an old key: %v %v", old, err)
	}
	// Put rev 1 back where older versions stored it.
	key, err := e.db.RevisionKey(ctx, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := e.objects.Get(ctx, key)
	oldKey := "traces/" + id + "/1-abc.json"
	e.objects.Put(ctx, oldKey, data) //nolint:errcheck
	e.objects.Delete(ctx, key)       //nolint:errcheck
	if _, err := e.db.pool.Exec(ctx, `UPDATE revisions SET object_key = $1 WHERE rev = 1`, oldKey); err != nil {
		t.Fatal(err)
	}

	old, err := e.db.OldObjects(ctx)
	if err != nil || len(old) != 1 || old[0].From != oldKey {
		t.Fatalf("old objects: %+v %v", old, err)
	}
	for range 2 { // the second time it's already moved
		if err := MoveObject(ctx, e.db, e.objects, old[0]); err != nil {
			t.Fatal(err)
		}
	}
	key, _ = e.db.RevisionKey(ctx, id, 1)
	got, err := e.objects.Get(ctx, key)
	if err != nil || string(got) != string(data) || key != old[0].To || e.objects.Len() != 2 {
		t.Errorf("after moving: key %s, %d objects, %v", key, e.objects.Len(), err)
	}
}
