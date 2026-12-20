//go:build pcsc

package apdu

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/ebfe/scard"
)

// PCSCAvailable reports whether this binary was built with the pcsc tag.
const PCSCAvailable = true

type pcscTransport struct {
	ctx  *scard.Context
	card *scard.Card
	t0   bool
}

// OpenPCSC connects to the first reader whose name contains reader (or the
// first reader when reader is empty) through pcsc-lite.
func OpenPCSC(reader string) (Transport, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, fmt.Errorf("apdu: pcscd unavailable: %w", err)
	}
	readers, err := ctx.ListReaders()
	if err != nil {
		_ = ctx.Release()
		return nil, fmt.Errorf("apdu: list readers: %w", err)
	}
	chosen := ""
	for _, name := range readers {
		if reader == "" || strings.Contains(strings.ToLower(name), strings.ToLower(reader)) {
			chosen = name
			break
		}
	}
	if chosen == "" {
		_ = ctx.Release()
		return nil, errors.New("apdu: no matching PC/SC reader")
	}
	card, err := ctx.Connect(chosen, scard.ShareShared, scard.ProtocolAny)
	if err != nil {
		_ = ctx.Release()
		return nil, fmt.Errorf("apdu: connect reader: %w", err)
	}
	return &pcscTransport{ctx: ctx, card: card, t0: card.ActiveProtocol() == scard.ProtocolT0}, nil
}

func (p *pcscTransport) Transmit(_ context.Context, command []byte) ([]byte, error) {
	if p.t0 {
		command = StripCase4Le(command)
	}
	return p.card.Transmit(command)
}

func (p *pcscTransport) Begin(context.Context) error { return p.card.BeginTransaction() }
func (p *pcscTransport) End() error                  { return p.card.EndTransaction(scard.LeaveCard) }

func (p *pcscTransport) Close() error {
	_ = p.card.Disconnect(scard.LeaveCard)
	return p.ctx.Release()
}
