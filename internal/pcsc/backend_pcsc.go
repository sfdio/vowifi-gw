//go:build pcsc && cgo

package pcsc

import (
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ebfe/scard"
)

type cachedReaderMeta struct {
	usbPath  string
	serialNo string
}

type nativeBackend struct {
	sysRoot   string
	mu        sync.Mutex
	cache     map[string]cachedReaderMeta
	lastNames []string
}

func newNativeBackend() Backend {
	return &nativeBackend{
		sysRoot: "/sys",
		cache:   make(map[string]cachedReaderMeta),
	}
}

func (b *nativeBackend) Available() bool { return true }

func (b *nativeBackend) InvalidateCache() {
	b.mu.Lock()
	clear(b.cache)
	b.lastNames = nil
	b.mu.Unlock()
}

func (b *nativeBackend) ListReaders(_ context.Context) ([]RawReader, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		b.InvalidateCache()
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer func() { _ = ctx.Release() }()

	names, err := ctx.ListReaders()
	if err != nil {
		return nil, nil
	}
	return b.snapshotReaders(ctx, names, 0)
}

func (b *nativeBackend) WatchOnce(ctx context.Context, prev []RawReader) ([]RawReader, error) {
	sctx, err := scard.EstablishContext()
	if err != nil {
		b.InvalidateCache()
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer func() { _ = sctx.Release() }()

	names, err := sctx.ListReaders()
	if err != nil {
		names = nil
	}
	prevMap := make(map[string]RawReader, len(prev))
	for _, r := range prev {
		prevMap[r.Name] = r
	}
	states := make([]scard.ReaderState, 0, len(names)+1)
	states = append(states, scard.ReaderState{
		Reader:       `\\?PnP?\Notification`,
		CurrentState: scard.StateUnaware,
	})
	for _, n := range names {
		cs := scard.StateUnaware
		if p, ok := prevMap[n]; ok {
			if p.CardPresent {
				cs = scard.StatePresent
			} else {
				cs = scard.StateEmpty
			}
			cs |= scard.StateFlag(uint32(p.EventCounter) << 16)
		}
		states = append(states, scard.ReaderState{Reader: n, CurrentState: cs})
	}
	timeout := 1500 * time.Millisecond
	if dl, ok := ctx.Deadline(); ok {
		if d := time.Until(dl); d > 0 && d < timeout {
			timeout = d
		}
	}
	_ = sctx.GetStatusChange(states, timeout)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	updated, err := sctx.ListReaders()
	if err != nil {
		updated = nil
	}
	pnpChanged := len(states) > 0 && (states[0].EventState&scard.StateChanged) != 0
	if pnpChanged || !slices.Equal(names, updated) {
		b.InvalidateCache()
	}
	return b.snapshotReaders(sctx, updated, 0)
}

func (b *nativeBackend) snapshotReaders(ctx *scard.Context, names []string, timeout time.Duration) ([]RawReader, error) {
	states := make([]scard.ReaderState, len(names))
	for i, n := range names {
		states[i] = scard.ReaderState{Reader: n, CurrentState: scard.StateUnaware}
	}
	if len(states) > 0 {
		_ = ctx.GetStatusChange(states, timeout)
	}
	b.mu.Lock()
	if !slices.Equal(b.lastNames, names) {
		clear(b.cache)
		b.lastNames = append([]string(nil), names...)
	}
	b.mu.Unlock()

	out := make([]RawReader, len(names))
	for i, n := range names {
		meta := b.lookupMetaCached(ctx, n)
		evState := states[i].EventState
		slot, slotKnown := ParseReaderSlotStrict(n)
		r := RawReader{
			Name:         n,
			Index:        i,
			USBPath:      meta.usbPath,
			SerialNo:     meta.serialNo,
			SlotNo:       slot,
			SlotKnown:    slotKnown,
			CardPresent:  (evState & scard.StatePresent) != 0,
			EventCounter: uint16(evState >> 16),
			ATR:          append([]byte(nil), states[i].Atr...),
		}
		populateReaderIdentity(&r)
		out[i] = r
	}
	return out, nil
}

func (b *nativeBackend) lookupMetaCached(ctx *scard.Context, name string) cachedReaderMeta {
	b.mu.Lock()
	if m, ok := b.cache[name]; ok {
		b.mu.Unlock()
		return m
	}
	b.mu.Unlock()

	meta := b.lookupMetaDirect(ctx, name)
	b.mu.Lock()
	b.cache[name] = meta
	b.mu.Unlock()
	return meta
}

func (b *nativeBackend) lookupMetaDirect(ctx *scard.Context, name string) cachedReaderMeta {
	card, err := ctx.Connect(name, scard.ShareDirect, scard.ProtocolUndefined)
	if err != nil {
		return cachedReaderMeta{}
	}
	defer func() { _ = card.Disconnect(scard.LeaveCard) }()
	var meta cachedReaderMeta
	if val, err := card.GetAttrib(scard.AttrChannelId); err == nil && len(val) >= 4 {
		v := binary.LittleEndian.Uint32(val[:4])
		if (v >> 16) == 0x0020 {
			bus := int((v >> 8) & 0xFF)
			dev := int(v & 0xFF)
			meta.usbPath = ResolveUSBPort(b.sysRoot, bus, dev)
		}
	}
	if sn, err := card.GetAttrib(scard.AttrVendorIfdSerialNo); err == nil && len(sn) > 0 {
		meta.serialNo = strings.Trim(strings.TrimSpace(string(sn)), "\x00")
	}
	return meta
}

func (b *nativeBackend) Open(_ context.Context, name string) (Card, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		b.InvalidateCache()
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
