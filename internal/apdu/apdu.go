// Package apdu carries the core's ExchangeAPDUs batches to a physical card.
//
// Payloads (commands and responses) are never logged or included in errors:
// they carry SIM authentication challenges and results.
package apdu

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// Transport sends one raw command APDU and returns the raw response
// (data followed by SW1 SW2). It performs no status-word handling.
type Transport interface {
	Transmit(ctx context.Context, command []byte) ([]byte, error)
	Close() error
}

// Transactional transports can lock the card for a whole batch (PC/SC).
type Transactional interface {
	Begin(ctx context.Context) error
	End() error
}

// maxContinuations bounds GET RESPONSE / corrected-length loops.
const maxContinuations = 32

// ErrStaleGeneration is returned for a batch whose generation is not the
// reader generation the host currently serves.
var ErrStaleGeneration = errors.New("apdu: stale reader generation")

// StatusError reports a transport failure without exposing the payload.
type StatusError struct {
	Index int
	Err   error
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("apdu: command %d failed: %v", e.Index, e.Err)
}
func (e *StatusError) Unwrap() error { return e.Err }

// Exchange sends command and resolves continuations as required by the core
// host ABI: 61xx/9Fxx are followed by GET RESPONSE (data accumulated), 6Cxx
// re-sends the command with the corrected Le. The final status word is kept.
func Exchange(ctx context.Context, t Transport, command []byte) ([]byte, error) {
	if len(command) < 4 {
		return nil, errors.New("apdu: command shorter than a header")
	}
	var data []byte
	current := append([]byte(nil), command...)
	for i := 0; i < maxContinuations; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		response, err := t.Transmit(ctx, current)
		if err != nil {
			return nil, err
		}
		if len(response) < 2 {
			return nil, errors.New("apdu: response without status word")
		}
		body, sw1, sw2 := response[:len(response)-2], response[len(response)-2], response[len(response)-1]
		switch sw1 {
		case 0x61, 0x9f:
			data = append(data, body...)
			current = []byte{getResponseCLA(command[0]), 0xc0, 0x00, 0x00, sw2}
			continue
		case 0x6c:
			current = withLe(current, sw2)
			continue
		}
		data = append(data, body...)
		return append(data, sw1, sw2), nil
	}
	return nil, errors.New("apdu: too many status-word continuations")
}

// getResponseCLA keeps the logical channel of cla. Proprietary classes
// (8X/CX) map to the interindustry class of the same channel; the GSM class
// A0 is kept.
func getResponseCLA(cla byte) byte {
	if cla == 0xa0 {
		return cla
	}
	return cla &^ 0x80
}

// withLe returns command with its expected length set to le.
func withLe(command []byte, le byte) []byte {
	out := append([]byte(nil), command...)
	switch {
	case len(out) == 4:
		return append(out, le)
	case len(out) == 5:
		out[4] = le
		return out
	}
	lc := int(out[4])
	switch len(out) {
	case 5 + lc:
		return append(out, le)
	case 6 + lc:
		out[len(out)-1] = le
	}
	return out
}

// StripCase4Le removes the trailing Le of a short case-4 APDU. T=0 cards take
// the data as a case-3 TPDU and signal the response with 61xx.
func StripCase4Le(command []byte) []byte {
	if len(command) > 5 {
		lc := int(command[4])
		if lc > 0 && len(command) == 6+lc {
			return command[:len(command)-1]
		}
	}
	return command
}

// Bridge implements the core Host.ExchangeAPDUs JSON contract on top of a
// Transport. Batches are serialized; a transport error closes the transport
// and the next batch reopens it through Open.
type Bridge struct {
	Open func() (Transport, error)

	mu         sync.Mutex
	transport  Transport
	generation int64
}

// NewBridge returns a bridge that serves generation gen.
func NewBridge(open func() (Transport, error), gen int64) *Bridge {
	return &Bridge{Open: open, generation: gen}
}

// SetGeneration changes the served generation (e.g. after a card change).
func (b *Bridge) SetGeneration(gen int64) {
	b.mu.Lock()
	b.generation = gen
	b.mu.Unlock()
}

func (b *Bridge) Generation() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.generation
}

type batchRequest struct {
	Commands   []string `json:"commands"`
	Generation int64    `json:"generation"`
}

type batchResponse struct {
	Responses []string `json:"responses"`
}

// ExchangeJSON executes one serialized batch.
func (b *Bridge) ExchangeJSON(ctx context.Context, requestJSON string) (string, error) {
	var request batchRequest
	if err := json.Unmarshal([]byte(requestJSON), &request); err != nil {
		return "", errors.New("apdu: malformed batch request")
	}
	commands := make([][]byte, len(request.Commands))
	for i, value := range request.Commands {
		raw, err := hex.DecodeString(strings.TrimSpace(value))
		if err != nil || len(raw) < 4 {
			return "", fmt.Errorf("apdu: command %d is not a valid APDU", i)
		}
		commands[i] = raw
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if request.Generation != b.generation {
		return "", ErrStaleGeneration
	}
	if b.transport == nil {
		if b.Open == nil {
			return "", errors.New("apdu: no transport configured")
		}
		t, err := b.Open()
		if err != nil {
			return "", fmt.Errorf("apdu: open reader: %w", err)
		}
		b.transport = t
	}
	if tx, ok := b.transport.(Transactional); ok {
		if err := tx.Begin(ctx); err != nil {
			b.resetLocked()
			return "", fmt.Errorf("apdu: begin transaction: %w", err)
		}
		defer func() {
			if b.transport != nil {
				_ = tx.End()
			}
		}()
	}
	out := batchResponse{Responses: make([]string, 0, len(commands))}
	for i, command := range commands {
		response, err := Exchange(ctx, b.transport, command)
		if err != nil {
			b.resetLocked()
			return "", &StatusError{Index: i, Err: err}
		}
		out.Responses = append(out.Responses, strings.ToUpper(hex.EncodeToString(response)))
		sw1, sw2 := response[len(response)-2], response[len(response)-1]
		if !(sw1 == 0x90 && sw2 == 0x00) && sw1 != 0x91 {
			// Abort the batch on error but return the final status words
			// collected so far; the core reports the failing status itself.
			for len(out.Responses) < len(commands) {
				out.Responses = append(out.Responses, fmt.Sprintf("%02X%02X", sw1, sw2))
			}
			break
		}
	}
	raw, _ := json.Marshal(out)
	return string(raw), nil
}

func (b *Bridge) resetLocked() {
	if b.transport != nil {
		_ = b.transport.Close()
		b.transport = nil
	}
}

// Close releases the transport.
func (b *Bridge) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.resetLocked()
	return nil
}
