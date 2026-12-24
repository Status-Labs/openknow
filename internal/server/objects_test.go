package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestDiskObjects(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "objects")
	d, err := NewDiskObjects(dir)
	if err != nil {
		t.Fatal(err)
	}
	const key = "traces/abc/1-x.json"
	if _, err := d.Get(ctx, key); !errors.Is(err, errNotFound) {
		t.Fatalf("missing object: %v", err)
	}
	if err := d.Put(ctx, key, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := d.Put(ctx, key, []byte("two")); err == nil {
		t.Fatal("overwrote an immutable object")
	}
	if got, err := d.Get(ctx, key); err != nil || string(got) != "one" {
		t.Fatalf("got %q, %v", got, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, key)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v, %v", fi, err)
	}
	for _, bad := range []string{"../escape.json", "traces/../../escape.json"} {
		if err := d.Put(ctx, bad, []byte("x")); err == nil {
			t.Errorf("Put(%q) escaped the directory", bad)
		}
	}
	for range 2 { // the second delete is a no-op
		if err := d.Delete(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Get(ctx, key); !errors.Is(err, errNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if tmp, _ := filepath.Glob(filepath.Join(dir, ".tmp-*")); len(tmp) != 0 {
		t.Errorf("left temporary files: %v", tmp)
	}
	if err := d.Ping(ctx); err != nil {
		t.Error(err)
	}
}

func TestS3PathStyle(t *testing.T) {
	var got string
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.URL.Path }))
	defer ts.Close()
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_ENDPOINT_URL_S3", ts.URL)
	o, err := NewS3Objects(context.Background(), "my-bucket", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Put(context.Background(), "traces/a.json", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if got != "/my-bucket/traces/a.json" {
		t.Errorf("path = %q", got)
	}
}
