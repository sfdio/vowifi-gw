//go:build !pcsc || !cgo

package pcsc

import "context"

type stubBackend struct{}

func newNativeBackend() Backend { return stubBackend{} }

func (stubBackend) Available() bool { return false }

func (stubBackend) ListReaders(_ context.Context) ([]RawReader, error) {
	return nil, ErrUnavailable
}

func (stubBackend) Open(_ context.Context, _ string) (Card, error) {
	return nil, ErrUnavailable
}
