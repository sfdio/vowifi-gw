package apdu

import (
	"context"
	"errors"
	"fmt"
)

// ChannelTransport opens a logical channel (MANAGE CHANNEL) on first use and
// rewrites the class byte of every basic-channel command to that channel, so
// the core's SELECT ADF (USIM/ISIM) does not disturb the modem's own use of
// the basic channel.
type ChannelTransport struct {
	Inner   Transport
	channel byte
	opened  bool
}

func (c *ChannelTransport) open(ctx context.Context) error {
	response, err := c.Inner.Transmit(ctx, []byte{0x00, 0x70, 0x00, 0x00, 0x01})
	if err != nil {
		return err
	}
	if len(response) != 3 || response[1] != 0x90 || response[2] != 0x00 {
		return errors.New("apdu: MANAGE CHANNEL open was refused")
	}
	if response[0] == 0 || response[0] > 19 {
		return fmt.Errorf("apdu: card returned unusable logical channel %d", response[0])
	}
	c.channel, c.opened = response[0], true
	return nil
}

// ChannelCLA maps a basic-channel class byte onto logical channel ch
// (ISO 7816-4 5.4.1: channels 1-3 in CLA bits 1-2, 4-19 in the further
// interindustry class 0x40-0x4F). Classes that already name a channel, and
// the GSM class A0, are returned unchanged.
func ChannelCLA(cla, ch byte) byte {
	if cla == 0xa0 || ch == 0 {
		return cla
	}
	proprietary := cla & 0x80
	if cla&0x40 != 0 || cla&0x03 != 0 {
		return cla
	}
	if ch <= 3 {
		return cla | ch
	}
	return proprietary | 0x40 | (ch - 4)
}

func (c *ChannelTransport) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	if !c.opened {
		if err := c.open(ctx); err != nil {
			return nil, err
		}
	}
	rewritten := append([]byte(nil), command...)
	rewritten[0] = ChannelCLA(rewritten[0], c.channel)
	return c.Inner.Transmit(ctx, rewritten)
}

func (c *ChannelTransport) Close() error {
	if c.opened {
		_, _ = c.Inner.Transmit(context.Background(), []byte{0x00, 0x70, 0x80, c.channel, 0x00})
		c.opened = false
	}
	return c.Inner.Close()
}

// Begin/End forward to the inner transport when it is transactional.
func (c *ChannelTransport) Begin(ctx context.Context) error {
	if tx, ok := c.Inner.(Transactional); ok {
		return tx.Begin(ctx)
	}
	return nil
}

func (c *ChannelTransport) End() error {
	if tx, ok := c.Inner.(Transactional); ok {
		return tx.End()
	}
	return nil
}
