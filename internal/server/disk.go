package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
)

// DiskObjects stores objects as files under one directory, for installs that
// don't want an S3-compatible store. Files are readable only by the server's
// user. All access goes through os.Root, so keys can't escape the directory.
type DiskObjects struct {
	root *os.Root
}

// NewDiskObjects opens dir, creating it if needed, and checks it is writable.
func NewDiskObjects(dir string) (*DiskObjects, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create storage directory: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open storage directory: %w", err)
	}
	d := &DiskObjects{root: root}
	probe, err := d.writeTemp(nil)
	if err == nil {
		err = root.Remove(probe)
	}
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("storage directory is not writable: %w", err)
	}
	return d, nil
}

// writeTemp writes data to a new, synced temporary file and returns its name.
func (d *DiskObjects) writeTemp(data []byte) (string, error) {
	name := ".tmp-" + randomToken(12)
	f, err := d.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = d.root.Remove(name)
		return "", err
	}
	return name, nil
}

// Put publishes a fully written file under key. Linking (rather than renaming)
// refuses to overwrite an existing object, like If-None-Match on S3.
func (d *DiskObjects) Put(_ context.Context, key string, data []byte) error {
	dir := path.Dir(key)
	if err := d.root.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := d.writeTemp(data)
	if err != nil {
		return err
	}
	defer d.root.Remove(tmp) //nolint:errcheck
	if err := d.root.Link(tmp, key); err != nil {
		return err
	}
	// Sync the directories up to the root, so the new entries survive a crash.
	for ; ; dir = path.Dir(dir) {
		if err := d.syncDir(dir); err != nil {
			return err
		}
		if dir == "." {
			return nil
		}
	}
}

func (d *DiskObjects) syncDir(name string) error {
	f, err := d.root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func (d *DiskObjects) Get(_ context.Context, key string) ([]byte, error) {
	f, err := d.root.Open(key)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, MaxObjectBytes))
}

// Delete removes an object. Deleting a missing object is not an error.
func (d *DiskObjects) Delete(_ context.Context, key string) error {
	if err := d.root.Remove(key); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (d *DiskObjects) Ping(context.Context) error {
	_, err := d.root.Stat(".")
	return err
}
