package sipbridge

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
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

type bridgeTicker interface {
	Chan() <-chan time.Time
	Stop()
}

type bridgeClock interface {
	Now() time.Time
	NewTicker(d time.Duration) bridgeTicker
}

type realBridgeTicker struct {
	t *time.Ticker
}

func (r realBridgeTicker) Chan() <-chan time.Time { return r.t.C }
func (r realBridgeTicker) Stop()                  { r.t.Stop() }

type realBridgeClock struct{}

func (realBridgeClock) Now() time.Time { return time.Now() }
func (realBridgeClock) NewTicker(d time.Duration) bridgeTicker {
	return realBridgeTicker{t: time.NewTicker(d)}
}

type jitterBuffer struct {
	mu            sync.Mutex
	frames        [][]byte
	max           int
	target        int
	maxPrimeWait  time.Duration
	nowFn         func() time.Time
	firstQueuedAt time.Time
	primed        bool
	drops         uint64
}

func newJitterBuffer(target, max int, maxPrimeWait time.Duration) *jitterBuffer {
	return &jitterBuffer{target: target, max: max, maxPrimeWait: maxPrimeWait, nowFn: time.Now}
}

func (j *jitterBuffer) now() time.Time {
	if j.nowFn != nil {
		return j.nowFn()
	}
	return time.Now()
}

func (j *jitterBuffer) push(frame []byte) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.frames) >= j.max {
		j.frames = j.frames[1:]
		j.drops++
	}
	if len(j.frames) == 0 {
		j.firstQueuedAt = j.now()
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
	if len(j.frames) == 0 {
		j.primed = false
		j.firstQueuedAt = time.Time{}
		return nil, false
	}
	if !j.primed {
		if j.maxPrimeWait > 0 && !j.firstQueuedAt.IsZero() && j.now().Sub(j.firstQueuedAt) >= j.maxPrimeWait {
			j.primed = true
		} else {
			return nil, false
		}
	}
	f := j.frames[0]
	j.frames = j.frames[1:]
	if len(j.frames) == 0 {
		j.firstQueuedAt = time.Time{}
	}
	return f, true
}

func (j *jitterBuffer) dropCount() uint64 {
	if j == nil {
		return 0
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.drops
}

// BridgeStats summarizes bidirectional RTP bridge counters and timing telemetry.
type BridgeStats struct {
	RxPackets    uint64
	RxVoice      uint64
	TxPackets    uint64
	TxVoice      uint64
	TxComfort    uint64
	TxUnderflows uint64
	DlDrops      uint64
	UlDrops      uint64
	FirstRxMs    int64
	FirstDlMs    int64
	DlMaxGapMs   int64
	Peer         string
}

// RTPBridge pumps bidirectional 20ms G.722 (16 kHz) / G.711 (8 kHz) RTP <->
// s16le PCM frames with symmetric RTP peer learning, bidirectional jitter
// buffering, comfort-silence warmup, PLC decay, automatic 8 kHz <-> 16 kHz
// resampling, and RFC 4733 DTMF hooks.
type RTPBridge struct {
	conn      *net.UDPConn
	localPort int
	pool      *PortPool
	codecPT   byte
	dtmfPT    byte
	onDTMF    func(digit string)
	stream    PCMStream
	g722Enc   *G722Encoder // owned exclusively by dlSendLoop
	g722Dec   *G722Decoder // owned exclusively by recvLoop

	mu           sync.RWMutex
	peer         *net.UDPAddr
	ssrc         uint32
	seq          uint16
	ts           uint32
	closed       bool
	startClaimed bool
	held         bool
	resumeMarker bool
	lastDTMF     uint32
	hasDTMF      bool
	rxPackets    uint64
	rxVoice      uint64
	txPackets    uint64
	txVoice      uint64
	txComfort    uint64
	txUnderflows uint64
	startedAt    time.Time
	firstRxMs    int64
	firstDlMs    int64
	dlMaxGapMs   int64
	ulJB         *jitterBuffer
	dlJB         *jitterBuffer
	clock        bridgeClock
	txObserver   func(pkt RTPPacket, sentAt time.Time)

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewRTPBridge(conn *net.UDPConn, localPort int, pool *PortPool, peer *net.UDPAddr, codecPT, dtmfPT byte, stream PCMStream, onDTMF func(string)) *RTPBridge {
	ctx, cancel := context.WithCancel(context.Background())
	var seed [6]byte
	_, _ = rand.Read(seed[:])
	return &RTPBridge{
		conn:      conn,
		localPort: localPort,
		pool:      pool,
		codecPT:   codecPT,
		dtmfPT:    dtmfPT,
		onDTMF:    onDTMF,
		stream:    stream,
		g722Enc:   NewG722Encoder(),
		g722Dec:   NewG722Decoder(),
		peer:      peer,
		ssrc:      RandomSSRC(),
		seq:       binary.BigEndian.Uint16(seed[:2]),
		ts:        binary.BigEndian.Uint32(seed[2:6]),
		firstRxMs: -1,
		firstDlMs: -1,
		clock:     realBridgeClock{},
		ctx:       ctx,
		cancel:    cancel,
	}
}

func (b *RTPBridge) setClock(c bridgeClock) {
	b.mu.Lock()
	if c == nil {
		b.clock = realBridgeClock{}
	} else {
		b.clock = c
	}
	b.mu.Unlock()
}

func (b *RTPBridge) activeClock() bridgeClock {
	b.mu.RLock()
	c := b.clock
	b.mu.RUnlock()
	if c == nil {
		return realBridgeClock{}
	}
	return c
}

func (b *RTPBridge) SetRemote(peer *net.UDPAddr, codecPT, dtmfPT byte) {
	b.mu.Lock()
	b.peer = peer
	b.codecPT = codecPT
	b.dtmfPT = dtmfPT
	b.mu.Unlock()
}

func (b *RTPBridge) SetHold(held bool) {
	b.mu.Lock()
	if b.held && !held {
		b.resumeMarker = true
	}
	b.held = held
	b.mu.Unlock()
}

// SetTxObserver registers an optional callback invoked right when dlSendLoop
// transmits an RTP packet, enabling deterministic send-side pacing verification.
func (b *RTPBridge) SetTxObserver(fn func(pkt RTPPacket, sentAt time.Time)) {
	b.mu.Lock()
	b.txObserver = fn
	b.mu.Unlock()
}

type queuedRTP struct {
	pkt    RTPPacket
	recvAt time.Time
}

// rtpReorderQueue orders incoming RTP packets per stream before stateful
// decoding (e.g. G.722) and cross-packet PCM framing. Owned exclusively by recvLoop.
type rtpReorderQueue struct {
	initialized bool
	ssrc        uint32
	pt          byte
	nextSeq     uint16
	maxWait     time.Duration
	maxWindow   int
	buf         map[uint16]queuedRTP
}

func newRTPReorderQueue(maxWait time.Duration, maxWindow int) *rtpReorderQueue {
	return &rtpReorderQueue{
		maxWait:   maxWait,
		maxWindow: maxWindow,
		buf:       make(map[uint16]queuedRTP),
	}
}

func (q *rtpReorderQueue) pending() bool {
	return len(q.buf) > 0
}

func (q *rtpReorderQueue) minSeq() (uint16, bool) {
	if len(q.buf) == 0 {
		return 0, false
	}
	var best uint16
	var bestDelta int32
	first := true
	for seq := range q.buf {
		delta := int32(int16(seq - q.nextSeq))
		if first || delta < bestDelta {
			best = seq
			bestDelta = delta
			first = false
		}
	}
	return best, true
}

func (q *rtpReorderQueue) drainContiguous(out []RTPPacket) []RTPPacket {
	for {
		item, ok := q.buf[q.nextSeq]
		if !ok {
			return out
		}
		delete(q.buf, q.nextSeq)
		q.nextSeq++
		out = append(out, item.pkt)
	}
}

func (q *rtpReorderQueue) push(pkt RTPPacket, now time.Time) (ready []RTPPacket, reset bool, gap bool) {
	if !q.initialized || pkt.SSRC != q.ssrc || pkt.PayloadType != q.pt {
		clear(q.buf)
		q.initialized = true
		q.ssrc = pkt.SSRC
		q.pt = pkt.PayloadType
		q.nextSeq = pkt.Sequence + 1
		return []RTPPacket{pkt}, true, false
	}
	delta := int16(pkt.Sequence - q.nextSeq)
	if delta < 0 {
		return nil, false, false
	}
	if delta == 0 {
		q.nextSeq++
		ready = q.drainContiguous([]RTPPacket{pkt})
		return ready, false, false
	}
	if _, dup := q.buf[pkt.Sequence]; dup {
		return nil, false, false
	}
	q.buf[pkt.Sequence] = queuedRTP{pkt: pkt, recvAt: now}
	if len(q.buf) > q.maxWindow || delta >= int16(q.maxWindow) {
		if minSeq, ok := q.minSeq(); ok {
			gap = true
			q.nextSeq = minSeq
			ready = q.drainContiguous(ready)
		}
	}
	return ready, false, gap
}

func (q *rtpReorderQueue) flushExpired(now time.Time) (ready []RTPPacket, gap bool) {
	for len(q.buf) > 0 {
		minSeq, ok := q.minSeq()
		if !ok {
			break
		}
		if now.Sub(q.buf[minSeq].recvAt) < q.maxWait {
			break
		}
		gap = true
		q.nextSeq = minSeq
		ready = q.drainContiguous(ready)
	}
	return ready, gap
}

func (b *RTPBridge) Start() {
	// Claim startup only once. Do not hold the bridge mutex across a stream callback.
	b.mu.Lock()
	if b.closed || b.startClaimed {
		b.mu.Unlock()
		return
	}
	b.startClaimed = true
	b.mu.Unlock()
	if drainer, ok := b.stream.(interface{ DrainPCM() }); ok {
		drainer.DrainPCM()
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.startedAt = time.Now()
	b.ulJB = newJitterBuffer(3, 10, 60*time.Millisecond)
	b.dlJB = newJitterBuffer(3, 10, 60*time.Millisecond)
	ulJB, dlJB := b.ulJB, b.dlJB
	// Close takes the same mutex before waiting. Register all four workers first.
	b.wg.Add(4)
	b.mu.Unlock()
	go b.recvLoop(ulJB)
	go b.playoutLoop(ulJB)
	go b.dlRecvLoop(dlJB)
	go b.dlSendLoop(dlJB)
}

func (b *RTPBridge) recvLoop(jb *jitterBuffer) {
	defer b.wg.Done()
	buf := make([]byte, 2048)
	rq := newRTPReorderQueue(30*time.Millisecond, 8)
	var pendingPCM []byte
	var pendingFrameBytes int
	var hasExpectedTS bool
	var expectedTS uint32

	processOrdered := func(pkt RTPPacket, reset, gap bool) {
		if reset {
			if pkt.PayloadType == PayloadG722 {
				b.g722Dec = NewG722Decoder()
			}
			pendingPCM = pendingPCM[:0]
			pendingFrameBytes = 0
			hasExpectedTS = false
		}
		if gap || pkt.Marker {
			pendingPCM = pendingPCM[:0]
		}
		if hasExpectedTS && pkt.Timestamp != expectedTS {
			pendingPCM = pendingPCM[:0]
		}

		var pcm []byte
		frameBytes := PCMBytesPerFrame
		var tsSamples uint32
		switch pkt.PayloadType {
		case PayloadG722:
			pcm = b.g722Dec.Decode(pkt.Payload)
			frameBytes = PCMBytesPerFrameWB
			tsSamples = uint32(len(pcm) / 4) // RFC 3551: 16 kHz G.722 uses 8 kHz clock
		case PayloadPCMA, PayloadPCMU:
			pcm = DecodePCMFrame(pkt.Payload, pkt.PayloadType)
			tsSamples = uint32(len(pcm) / 2)
		default:
			return
		}
		expectedTS = pkt.Timestamp + tsSamples
		hasExpectedTS = true

		if pcmHasVoice(pcm) {
			b.mu.Lock()
			b.rxVoice++
			b.mu.Unlock()
		}
		if pendingFrameBytes != frameBytes {
			pendingPCM = pendingPCM[:0]
			pendingFrameBytes = frameBytes
		}
		pendingPCM = append(pendingPCM, pcm...)
		for len(pendingPCM) >= frameBytes {
			jb.push(pendingPCM[:frameBytes])
			remaining := len(pendingPCM) - frameBytes
			if remaining > 0 {
				copy(pendingPCM[:remaining], pendingPCM[frameBytes:])
			}
			pendingPCM = pendingPCM[:remaining]
		}
	}

	for {
		if b.ctx.Err() != nil {
			return
		}
		wait := 200 * time.Millisecond
		if rq.pending() {
			wait = 20 * time.Millisecond
		}
		_ = b.conn.SetReadDeadline(time.Now().Add(wait))
		n, addr, err := b.conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if expired, gap := rq.flushExpired(time.Now()); len(expired) > 0 {
					for i, p := range expired {
						processOrdered(p, false, gap && i == 0)
					}
				}
				continue
			}
			return
		}
		pkt, err := DecodeRTP(buf[:n])
		if err != nil {
			continue
		}
		now := time.Now()
		// Symmetric RTP: learn the softphone's actual NAT/source endpoint.
		b.mu.Lock()
		b.rxPackets++
		if b.firstRxMs < 0 && !b.startedAt.IsZero() {
			b.firstRxMs = time.Since(b.startedAt).Milliseconds()
		}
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
		switch pkt.PayloadType {
		case PayloadG722, PayloadPCMA, PayloadPCMU:
		default:
			_ = codecPT
			continue
		}
		if expired, gap := rq.flushExpired(now); len(expired) > 0 {
			for i, p := range expired {
				processOrdered(p, false, gap && i == 0)
			}
		}
		ready, reset, gap := rq.push(pkt, now)
		for i, p := range ready {
			processOrdered(p, reset && i == 0, gap && i == 0)
		}
	}
}

func (b *RTPBridge) playoutLoop(jb *jitterBuffer) {
	defer b.wg.Done()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	silence8k := make([]byte, PCMBytesPerFrame)
	silence16k := make([]byte, PCMBytesPerFrameWB)
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-ticker.C:
			if b.stream == nil {
				continue
			}
			frame, ok := jb.pop()
			b.mu.RLock()
			isWB := b.codecPT == PayloadG722
			held := b.held
			b.mu.RUnlock()
			if !ok || held {
				if isWB {
					frame = silence16k
				} else {
					frame = silence8k
				}
			}
			_ = b.stream.WritePCM(frame)
		}
	}
}

func (b *RTPBridge) dlRecvLoop(dlJB *jitterBuffer) {
	defer b.wg.Done()
	var lastArr time.Time
	for {
		if b.ctx.Err() != nil {
			return
		}
		if b.stream == nil {
			timer := time.NewTimer(20 * time.Millisecond)
			select {
			case <-b.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		pcm := b.stream.ReadPCM()
		if len(pcm) != PCMBytesPerFrame && len(pcm) != PCMBytesPerFrameWB {
			continue
		}
		now := time.Now()
		var gapMs int64
		if !lastArr.IsZero() {
			gapMs = now.Sub(lastArr).Milliseconds()
		}
		lastArr = now
		b.mu.Lock()
		if b.firstDlMs < 0 && !b.startedAt.IsZero() {
			b.firstDlMs = time.Since(b.startedAt).Milliseconds()
		}
		if gapMs > b.dlMaxGapMs {
			b.dlMaxGapMs = gapMs
		}
		b.mu.Unlock()
		dlJB.push(pcm)
	}
}

func (b *RTPBridge) dlSendLoop(dlJB *jitterBuffer) {
	defer b.wg.Done()
	clk := b.activeClock()
	dlJB.mu.Lock()
	dlJB.nowFn = clk.Now
	dlJB.mu.Unlock()
	ticker := clk.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	var up resampler8to16
	var down resampler16to8
	var lastPeer string
	var lastPCM []byte
	hadAudio := false
	underflowDepth := 0
	silence8k := make([]byte, PCMBytesPerFrame)
	silence16k := make([]byte, PCMBytesPerFrameWB)
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-ticker.Chan():
			if b.stream == nil {
				continue
			}
			b.mu.RLock()
			peer := b.peer
			pt := b.codecPT
			rxCount := b.rxPackets
			txCount := b.txPackets
			held := b.held
			b.mu.RUnlock()
			if peer == nil || held {
				continue
			}
			pcm, ok := dlJB.pop()
			isComfort := false
			isUnderflow := false
			if ok {
				if underflowDepth > 0 {
					fadeInPCM(pcm, len(pcm)/8)
				}
				hadAudio = true
				underflowDepth = 0
				lastPCM = append(lastPCM[:0], pcm...)
			} else {
				// Avoid sending comfort silence to an unverified initial_peer
				// before any softphone RTP or carrier audio has flowed.
				if rxCount == 0 && txCount == 0 {
					continue
				}
				isComfort = true
				if hadAudio {
					isUnderflow = true
					underflowDepth++
					if underflowDepth <= 3 && len(lastPCM) > 0 {
						pcm = concealPCM(lastPCM, underflowDepth, len(lastPCM))
					} else if pt == PayloadG722 {
						pcm = silence16k
					} else {
						pcm = silence8k
					}
				} else if pt == PayloadG722 {
					pcm = silence16k
				} else {
					pcm = silence8k
				}
			}
			b.mu.Lock()
			seq := b.seq
			ts := b.ts
			ssrc := b.ssrc
			forceMarker := b.resumeMarker
			b.resumeMarker = false
			b.seq++
			// Per RFC 3551, G.722, PCMA, and PCMU all advance RTP timestamp by 160 per 20 ms.
			b.ts += SamplesPerFrame
			b.mu.Unlock()

			peerStr := peer.String()
			marker := forceMarker || peerStr != lastPeer
			if marker {
				if pt == PayloadG722 {
					b.g722Enc = NewG722Encoder()
				}
				lastPeer = peerStr
			}
			voice := !isComfort && pcmHasVoice(pcm)
			var encoded []byte
			if pt == PayloadG722 {
				if len(pcm) == PCMBytesPerFrame {
					pcm = up.process(pcm)
				}
				encoded = b.g722Enc.Encode(pcm)
			} else {
				if len(pcm) == PCMBytesPerFrameWB {
					pcm = down.process(pcm)
				}
				encoded = EncodePCMFrame(pcm, pt)
			}
			pktOut := RTPPacket{
				Marker:      marker,
				PayloadType: pt,
				Sequence:    seq,
				Timestamp:   ts,
				SSRC:        ssrc,
				Payload:     encoded,
			}
			raw := EncodeRTP(pktOut)
			if _, err := b.conn.WriteToUDP(raw, peer); err == nil {
				sentAt := clk.Now()
				b.mu.Lock()
				b.txPackets++
				if voice {
					b.txVoice++
				}
				if isComfort {
					b.txComfort++
				}
				if isUnderflow {
					b.txUnderflows++
				}
				obs := b.txObserver
				b.mu.Unlock()
				if obs != nil {
					obs(pktOut, sentAt)
				}
			}
		}
	}
}

func concealPCM(previous []byte, depth, frameBytes int) []byte {
	out := make([]byte, frameBytes)
	if len(previous) < len(out) || len(out) < 2 {
		return out
	}
	startGain := []float64{0.90, 0.30, 0.08}[min(max(depth-1, 0), 2)]
	endGain := []float64{0.30, 0.08, 0.00}[min(max(depth-1, 0), 2)]
	lastSample := int16(binary.LittleEndian.Uint16(previous[len(out)-2:]))
	denom := float64(frameBytes/2 - 1)
	for offset := 0; offset < len(out); offset += 2 {
		position := float64(offset/2) / denom
		weight := 0.5 - 0.5*math.Cos(math.Pi*position)
		gain := startGain + (endGain-startGain)*weight
		binary.LittleEndian.PutUint16(out[offset:], uint16(int16(float64(lastSample)*gain)))
	}
	return out
}

func fadeInPCM(frame []byte, samples int) {
	count := min(len(frame)/2, samples)
	if count <= 0 {
		return
	}
	for index := 0; index < count; index++ {
		position := float64(index+1) / float64(count)
		gain := 0.5 - 0.5*math.Cos(math.Pi*position)
		offset := index * 2
		sample := int16(binary.LittleEndian.Uint16(frame[offset:]))
		binary.LittleEndian.PutUint16(frame[offset:], uint16(int16(float64(sample)*gain)))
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

func (b *RTPBridge) ExtendedStats() BridgeStats {
	b.mu.RLock()
	st := BridgeStats{
		RxPackets:    b.rxPackets,
		RxVoice:      b.rxVoice,
		TxPackets:    b.txPackets,
		TxVoice:      b.txVoice,
		TxComfort:    b.txComfort,
		TxUnderflows: b.txUnderflows,
		FirstRxMs:    b.firstRxMs,
		FirstDlMs:    b.firstDlMs,
		DlMaxGapMs:   b.dlMaxGapMs,
	}
	if b.peer != nil {
		st.Peer = b.peer.String()
	}
	ulJB, dlJB := b.ulJB, b.dlJB
	b.mu.RUnlock()
	st.UlDrops = ulJB.dropCount()
	st.DlDrops = dlJB.dropCount()
	return st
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
