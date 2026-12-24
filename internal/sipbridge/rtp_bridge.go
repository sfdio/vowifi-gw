package sipbridge

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"
)

// PCMStream abstracts mobilecore's 20ms 8kHz s16le mono PCM interface.
type PCMStream interface {
	ReadPCM() []byte
	WritePCM(pcm []byte) error
}

type PortPool struct {
	mu    sync.Mutex
	start int
	end   int
	used  map[int]bool
}

func NewPortPool(start, end int) *PortPool {
	if start <= 0 {
		start = 20000
	}
	if end < start {
		end = start + 99
	}
	return &PortPool{start: start, end: end, used: make(map[int]bool)}
}

func (p *PortPool) AllocateUDP() (*net.UDPConn, int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for port := p.start; port <= p.end; port++ {
		if p.used[port] {
			continue
		}
		conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
		if err != nil {
			continue
		}
		p.used[port] = true
		return conn, port, nil
	}
	return nil, 0, fmt.Errorf("rtp: no free UDP ports in %d-%d", p.start, p.end)
}

func (p *PortPool) Release(port int) {
	p.mu.Lock()
	delete(p.used, port)
	p.mu.Unlock()
}

type jitterBuffer struct {
	mu     sync.Mutex
	frames [][]byte
	max    int
	target int
	primed bool
}

func newJitterBuffer(target, max int) *jitterBuffer {
	return &jitterBuffer{target: target, max: max}
}

func (j *jitterBuffer) push(frame []byte) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.frames) >= j.max {
		j.frames = j.frames[1:]
	}
	cp := make([]byte, len(frame))
	copy(cp, frame)
	j.frames = append(j.frames, cp)
	if len(j.frames) >= j.target {
		j.primed = true
	}
}

func (j *jitterBuffer) pop() ([]byte, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.primed {
		return nil, false
	}
	if len(j.frames) == 0 {
		j.primed = false
		return nil, false
	}
	f := j.frames[0]
	j.frames = j.frames[1:]
	return f, true
}

// RTPBridge pumps bidirectional 20ms G.711 RTP <-> s16le PCM frames with
// symmetric RTP peer learning, ring jitter buffering, and RFC 4733 DTMF hooks.
type RTPBridge struct {
	conn      *net.UDPConn
	localPort int
	pool      *PortPool
	codecPT   byte
	dtmfPT    byte
	onDTMF    func(digit string)
	stream    PCMStream

	mu        sync.RWMutex
	peer      *net.UDPAddr
	ssrc      uint32
	seq       uint16
	ts        uint32
	closed    bool
	lastDTMF  uint32
	hasDTMF   bool
	rxPackets uint64
	rxVoice   uint64
	txPackets uint64
	txVoice   uint64

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewRTPBridge(conn *net.UDPConn, localPort int, pool *PortPool, peer *net.UDPAddr, codecPT, dtmfPT byte, stream PCMStream, onDTMF func(string)) *RTPBridge {
	ctx, cancel := context.WithCancel(context.Background())
	return &RTPBridge{
		conn:      conn,
		localPort: localPort,
		pool:      pool,
		codecPT:   codecPT,
		dtmfPT:    dtmfPT,
		onDTMF:    onDTMF,
		stream:    stream,
		peer:      peer,
		ssrc:      RandomSSRC(),
		ctx:       ctx,
		cancel:    cancel,
	}
}

func (b *RTPBridge) SetRemote(peer *net.UDPAddr, codecPT, dtmfPT byte) {
	b.mu.Lock()
	b.peer = peer
	b.codecPT = codecPT
	b.dtmfPT = dtmfPT
	b.mu.Unlock()
}

func (b *RTPBridge) Start() {
	jb := newJitterBuffer(2, 8)
	b.wg.Add(3)
	go b.recvLoop(jb)
	go b.playoutLoop(jb)
	go b.sendLoop()
}

func (b *RTPBridge) recvLoop(jb *jitterBuffer) {
	defer b.wg.Done()
	buf := make([]byte, 2048)
	for {
		if b.ctx.Err() != nil {
			return
		}
		_ = b.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, addr, err := b.conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		pkt, err := DecodeRTP(buf[:n])
		if err != nil {
			continue
		}
		// Symmetric RTP: learn the softphone's actual NAT/source endpoint.
		b.mu.Lock()
		b.rxPackets++
		if addr != nil {
			b.peer = addr
		}
		b.mu.Unlock()
		b.mu.RLock()
		codecPT, dtmfPT := b.codecPT, b.dtmfPT
		b.mu.RUnlock()

		if pkt.PayloadType == dtmfPT {
			digit, end, _, ok := DecodeRFC4733(pkt.Payload)
			if ok && end {
				b.mu.Lock()
				dup := b.hasDTMF && b.lastDTMF == pkt.Timestamp
				b.lastDTMF = pkt.Timestamp
				b.hasDTMF = true
				b.mu.Unlock()
				if !dup && b.onDTMF != nil {
					go b.onDTMF(digit)
				}
			}
			continue
		}
		if pkt.PayloadType != PayloadPCMA && pkt.PayloadType != PayloadPCMU {
			_ = codecPT
			continue
		}
		pcm := DecodePCMFrame(pkt.Payload, pkt.PayloadType)
		if pcmHasVoice(pcm) {
			b.mu.Lock()
			b.rxVoice++
			b.mu.Unlock()
		}
		if len(pcm) == PCMBytesPerFrame {
			jb.push(pcm)
		} else if len(pcm) > 0 {
			for off := 0; off+PCMBytesPerFrame <= len(pcm); off += PCMBytesPerFrame {
				jb.push(pcm[off : off+PCMBytesPerFrame])
			}
		}
	}
}

func (b *RTPBridge) playoutLoop(jb *jitterBuffer) {
	defer b.wg.Done()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	silence := make([]byte, PCMBytesPerFrame)
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-ticker.C:
			if b.stream == nil {
				continue
			}
			frame, ok := jb.pop()
			if !ok {
				frame = silence
			}
			_ = b.stream.WritePCM(frame)
		}
	}
}

func (b *RTPBridge) sendLoop() {
	defer b.wg.Done()
	for {
		if b.ctx.Err() != nil {
			return
		}
		if b.stream == nil {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		pcm := b.stream.ReadPCM()
		if len(pcm) != PCMBytesPerFrame {
			continue
		}
		b.mu.Lock()
		peer := b.peer
		pt := b.codecPT
		seq := b.seq
		ts := b.ts
		ssrc := b.ssrc
		b.seq++
		b.ts += SamplesPerFrame
		b.mu.Unlock()

		if peer == nil {
			continue
		}
		voice := pcmHasVoice(pcm)
		encoded := EncodePCMFrame(pcm, pt)
		raw := EncodeRTP(RTPPacket{
			PayloadType: pt,
			Sequence:    seq,
			Timestamp:   ts,
			SSRC:        ssrc,
			Payload:     encoded,
		})
		if _, err := b.conn.WriteToUDP(raw, peer); err == nil {
			b.mu.Lock()
			b.txPackets++
			if voice {
				b.txVoice++
			}
			b.mu.Unlock()
		}
	}
}

func pcmHasVoice(pcm []byte) bool {
	for i := 0; i+1 < len(pcm); i += 2 {
		s := int16(binary.LittleEndian.Uint16(pcm[i : i+2]))
		if s > 64 || s < -64 {
			return true
		}
	}
	return false
}

func (b *RTPBridge) Stats() (rx, tx uint64, peer string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.peer != nil {
		peer = b.peer.String()
	}
	return b.rxPackets, b.txPackets, peer
}

func (b *RTPBridge) DetailedStats() (rx, rxVoice, tx, txVoice uint64, peer string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.peer != nil {
		peer = b.peer.String()
	}
	return b.rxPackets, b.rxVoice, b.txPackets, b.txVoice, peer
}

func (b *RTPBridge) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	b.mu.Unlock()
	b.cancel()
	_ = b.conn.Close()
	b.wg.Wait()
	if b.pool != nil {
		b.pool.Release(b.localPort)
	}
}
