package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// Objects stores immutable trace snapshots.
type Objects interface {
	Put(ctx context.Context, key string, data []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
	Delete(ctx context.Context, key string) error
	Ping(ctx context.Context) error
}

// S3Objects talks to any S3-compatible store. Credentials, endpoint and region
// come from the standard AWS_* environment variables.
type S3Objects struct {
	client *s3.Client
	bucket string
}

// NewS3Objects builds a client for bucket. pathStyle puts the bucket in the URL
// path instead of the hostname, which many self-hosted stores need.
func NewS3Objects(ctx context.Context, bucket string, pathStyle bool) (*S3Objects, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("load S3 config: %w", err)
	}
	if cfg.Region == "" {
		cfg.Region = "auto"
	}
	return &S3Objects{client: s3.NewFromConfig(cfg, func(o *s3.Options) { o.UsePathStyle = pathStyle }), bucket: bucket}, nil
}

func (o *S3Objects) Put(ctx context.Context, key string, data []byte) error {
	_, err := o.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(o.bucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(data),
		ContentType: aws.String("application/json"),
		// Revisions are immutable: refuse to overwrite an existing object.
		IfNoneMatch: aws.String("*"),
	})
	return err
}

// Delete removes an object. Deleting a missing object is not an error.
func (o *S3Objects) Delete(ctx context.Context, key string) error {
	_, err := o.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(o.bucket), Key: aws.String(key)})
	return err
}

// MaxObjectBytes bounds reads; uploads are capped well below this.
const MaxObjectBytes = 64 << 20

func (o *S3Objects) Get(ctx context.Context, key string) ([]byte, error) {
	out, err := o.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(o.bucket), Key: aws.String(key)})
	if err != nil {
		var nsk *types.NoSuchKey
		if errors.As(err, &nsk) {
			return nil, errNotFound
		}
		return nil, err
	}
	defer out.Body.Close()
	return io.ReadAll(io.LimitReader(out.Body, MaxObjectBytes))
}

func (o *S3Objects) Ping(ctx context.Context) error {
	_, err := o.client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(o.bucket)})
	return err
}

// MemObjects is an in-memory store for tests.
type MemObjects struct {
	mu   sync.Mutex
	data map[string][]byte
}

func NewMemObjects() *MemObjects { return &MemObjects{data: map[string][]byte{}} }

func (m *MemObjects) Put(_ context.Context, key string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data[key]; ok {
		return fmt.Errorf("object %s already exists", key)
	}
	m.data[key] = bytes.Clone(data)
	return nil
}

func (m *MemObjects) Get(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.data[key]
	if !ok {
		return nil, errNotFound
	}
	return bytes.Clone(d), nil
}

func (m *MemObjects) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

func (m *MemObjects) Ping(context.Context) error { return nil }

// Len returns the number of stored objects.
func (m *MemObjects) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.data)
}
