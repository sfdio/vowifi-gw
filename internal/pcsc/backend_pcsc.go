//go:build pcsc && cgo

package pcsc

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/ebfe/scard"
)

type nativeBackend struct {
	sysRoot string
}

func newNativeBackend() Backend {
	return &nativeBackend{sysRoot: "/sys"}
}

func (b *nativeBackend) Available() bool { return true }

func (b *nativeBackend) ListReaders(_ context.Context) ([]RawReader, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer func() { _ = ctx.Release() }()

	names, err := ctx.ListReaders()
	if err != nil {
		return nil, nil
	}
	states := make([]scard.ReaderState, len(names))
	for i, n := range names {
		states[i] = scard.ReaderState{Reader: n, CurrentState: scard.StateUnaware}
	}
	_ = ctx.GetStatusChange(states, 0)

	out := make([]RawReader, len(names))
	for i, n := range names {
		present := (states[i].EventState & scard.StatePresent) != 0
		out[i] = RawReader{
			Name:        n,
			Index:       i,
			USBPath:     b.lookupUSBPath(ctx, n),
			CardPresent: present,
		}
	}
	return out, nil
}

func (b *nativeBackend) lookupUSBPath(ctx *scard.Context, name string) string {
	card, err := ctx.Connect(name, scard.ShareDirect, scard.ProtocolUndefined)
	if err != nil {
		return ""
	}
	defer func() { _ = card.Disconnect(scard.LeaveCard) }()
	val, err := card.GetAttrib(scard.AttrChannelId)
	if err != nil || len(val) < 4 {
		return ""
	}
	v := binary.LittleEndian.Uint32(val[:4])
	if (v >> 16) != 0x0020 {
		return ""
	}
	bus := int((v >> 8) & 0xFF)
	dev := int(v & 0xFF)
	return ResolveUSBPort(b.sysRoot, bus, dev)
}

func (b *nativeBackend) Open(_ context.Context, name string) (Card, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	card, err := ctx.Connect(name, scard.ShareShared, scard.ProtocolAny)
	if err != nil {
		_ = ctx.Release()
		return nil, err
	}
	return &scardCard{ctx: ctx, card: card}, nil
}

type scardCard struct {
	ctx  *scard.Context
	card *scard.Card
}

func (c *scardCard) BeginTransaction() error { return c.card.BeginTransaction() }
func (c *scardCard) EndTransaction() error   { return c.card.EndTransaction(scard.LeaveCard) }
func (c *scardCard) Transmit(cmd []byte) ([]byte, error) {
	return c.card.Transmit(cmd)
}
func (c *scardCard) Close() error {
	_ = c.card.Disconnect(scard.LeaveCard)
	return c.ctx.Release()
}
