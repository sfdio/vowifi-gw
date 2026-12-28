package v2runtime

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/simdev"
	"github.com/sfdio/vowifi-gw/internal/store"
)

const (
	obsCardA = "8901410427960534102"
	obsCardB = "8944100023456786931"
)

func encICCID(iccid string) []byte {
	s := iccid
	if len(s)%2 == 1 {
		s += "F"
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		nib := func(c byte) byte {
			if c >= '0' && c <= '9' {
				return c - '0'
			}
			return 0x0F
		}
		out[i/2] = (nib(s[i+1]) << 4) | nib(s[i])
	}
	return out
}

func encIMSI(imsi string) []byte {
	d := "9" + imsi
	if len(d)%2 == 1 {
		d += "F"
	}
	b := encICCID(d)
	return append([]byte{byte(len(b))}, b...)
}

type obsCard struct {
	iccid string
	mcc   string
	mnc   string
	selEF uint16
}

func (c *obsCard) BeginTransaction() error { return nil }
func (c *obsCard) EndTransaction() error   { return nil }
func (c *obsCard) Close() error            { return nil }
func (c *obsCard) Transmit(cmd []byte) ([]byte, error) {
	usim := "A0000000871002FFFFFFFF8903020000"
	switch cmd[1] {
	case 0xA4:
		if cmd[2] == 0x00 && len(cmd) >= 7 {
			fid := (uint16(cmd[5]) << 8) | uint16(cmd[6])
			c.selEF = fid
			if fid == 0x2F00 {
				b, _ := hex.DecodeString("621a8205422100260383022f008a01058b032f0607800200728801f0")
				return append(b, 0x90, 0x00), nil
			}
		}
		return []byte{0x90, 0x00}, nil
	case 0x20:
		return []byte{0x90, 0x00}, nil
	case 0xB0:
		switch c.selEF {
		case 0x2FE2:
			raw := encICCID(c.iccid)
			pad := make([]byte, 10)
			for i := range pad {
				pad[i] = 0xFF
			}
			copy(pad, raw)
			return append(pad, 0x90, 0x00), nil
		case 0x6F07:
			return append(encIMSI(c.mcc+c.mnc+"123456789"), 0x90, 0x00), nil
		case 0x6FAD:
			mncLen := byte(len(c.mnc))
			if mncLen != 2 && mncLen != 3 {
				mncLen = 3
			}
			return []byte{0x00, 0x00, 0x00, mncLen, 0x90, 0x00}, nil
		}
	case 0xB2:
		if c.selEF == 0x2F00 && cmd[2] == 1 {
			b, _ := hex.DecodeString(usim)
			return append(append([]byte{0x61, byte(len(b) + 2), 0x4F, byte(len(b))}, b...), 0x90, 0x00), nil
		}
	}
	return []byte{0x6A, 0x82}, nil
}

type obsBackend struct {
	mu      sync.Mutex
	readers []pcsc.RawReader
	cards   map[string]*obsCard
	failErr error
	ch      chan struct{}
}

func newObsBackend() *obsBackend {
	return &obsBackend{ch: make(chan struct{}, 8)}
}
func (b *obsBackend) Available() bool { return true }
func (b *obsBackend) set(readers []pcsc.RawReader, cards map[string]*obsCard, failErr error) {
	b.mu.Lock()
	b.readers = append([]pcsc.RawReader(nil), readers...)
	b.cards = cards
	b.failErr = failErr
	b.mu.Unlock()
	select {
	case b.ch <- struct{}{}:
	default:
	}
}
func (b *obsBackend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failErr != nil {
		return nil, b.failErr
	}
	out := make([]pcsc.RawReader, len(b.readers))
	copy(out, b.readers)
	return out, nil
}
func (b *obsBackend) WatchOnce(ctx context.Context, prev []pcsc.RawReader) ([]pcsc.RawReader, error) {
	if prev != nil {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-b.ch:
		}
	}
	return b.ListReaders(ctx)
}
func (b *obsBackend) Open(_ context.Context, name string) (pcsc.Card, error) {
	b.mu.Lock()
	c := b.cards[name]
	b.mu.Unlock()
	if c == nil {
		return nil, pcsc.ErrNoCard
	}
	return c, nil
}

type noopEngine struct{ host mobilecore.Host }

func (noopEngine) Start(string) error             { return nil }
func (noopEngine) Stop() error                    { return nil }
func (noopEngine) Command(string) (string, error) { return "{}", nil }
func (noopEngine) ReadPCM() []byte                { return nil }
func (noopEngine) WritePCM([]byte) error          { return nil }
func (noopEngine) Close() error                   { return nil }

func obsRow(counter uint16, present bool) pcsc.RawReader {
	return pcsc.RawReader{
		Name:         "Sim Reader 00 00",
		USBPath:      "1-9",
		SerialNo:     "OBS-MOCK-1",
		CardPresent:  present,
		EventCounter: counter,
		ATR:          []byte{0x3b, 0x01},
	}
}

func waitFor(t *testing.T, timeout time.Duration, fn func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", msg)
}

func lockWriterDB(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(0)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`BEGIN IMMEDIATE`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	return db
}

func TestStage3AObserverRecoverStableB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "v2.db")
	st, err := store.OpenV2(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Shorten busy_timeout on a separate lock-holding scenario via rapid lock test.
	rawDB, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(100)")
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	b := newObsBackend()
	svc := pcsc.NewWithBackend(b)
	mgr := gateway.NewReaderManager(st, svc, gateway.ReaderManagerOptions{
		EngineFactory: func(h mobilecore.Host) gateway.VoWiFiEngine { return noopEngine{host: h} },
	})
	defer mgr.Close()

	// Wrap manager to inject one transient SQLite BUSY error on the first swap event.
	rec := &faultInjectingMgr{inner: mgr, failNextSwap: true}
	obs := NewObserver(svc, rec, ObserverOptions{BaseBackoff: 40 * time.Millisecond, MaxBackoff: 120 * time.Millisecond})

	rowA := obsRow(1, true)
	b.set([]pcsc.RawReader{rowA}, map[string]*obsCard{rowA.Name: {iccid: obsCardA, mcc: "310", mnc: "280"}}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- obs.Run(ctx) }()

	waitFor(t, 2*time.Second, func() bool {
		snaps := mgr.Snapshots()
		return len(snaps) == 1 && snaps[0].ICCID == obsCardA && snaps[0].State == gateway.StateStandby
	}, "initial card A standby")

	// Swap to B while injection returns SQLITE_BUSY (code 5) via real error message.
	rowB := obsRow(3, true)
	b.set([]pcsc.RawReader{rowB}, map[string]*obsCard{rowB.Name: {iccid: obsCardB, mcc: "234", mnc: "20"}}, nil)

	waitFor(t, 3*time.Second, func() bool {
		snaps := mgr.Snapshots()
		return len(snaps) == 1 && snaps[0].ICCID == obsCardB && snaps[0].State == gateway.StateStandby && obs.Status().FullRecoveryCount == 1
	}, "recovery to unchanged card B via single full sync")

	if obs.Status().Degraded {
		t.Fatalf("expected Degraded=false after recovery, got %+v", obs.Status())
	}
	ver := mgr.Snapshots()[0].SlotVersion
	// A subsequent identical full sync must keep the same slot version.
	if err := mgr.SyncSnapshot(context.Background(), []pcsc.RawReader{rowB}); err != nil {
		t.Fatal(err)
	}
	if got := mgr.Snapshots()[0].SlotVersion; got != ver {
		t.Fatalf("identical sync changed slot_version %q -> %q", ver, got)
	}
	cancel()
	<-done
}

func TestStage3AObserverRecoverBRemoved(t *testing.T) {
	st, err := store.OpenV2(filepath.Join(t.TempDir(), "v2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b := newObsBackend()
	svc := pcsc.NewWithBackend(b)
	mgr := gateway.NewReaderManager(st, svc, gateway.ReaderManagerOptions{
		EngineFactory: func(h mobilecore.Host) gateway.VoWiFiEngine { return noopEngine{host: h} },
	})
	defer mgr.Close()

	rec := &faultInjectingMgr{inner: mgr, failNextSwap: true, onFail: func() {
		// Remove B before the recovery poll runs.
		b.set([]pcsc.RawReader{obsRow(4, false)}, nil, nil)
	}}
	obs := NewObserver(svc, rec, ObserverOptions{BaseBackoff: 40 * time.Millisecond, MaxBackoff: 120 * time.Millisecond})
	rowA := obsRow(1, true)
	b.set([]pcsc.RawReader{rowA}, map[string]*obsCard{rowA.Name: {iccid: obsCardA, mcc: "310", mnc: "280"}}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- obs.Run(ctx) }()

	waitFor(t, 2*time.Second, func() bool {
		snaps := mgr.Snapshots()
		return len(snaps) == 1 && snaps[0].ICCID == obsCardA
	}, "card A present")

	rowB := obsRow(3, true)
	b.set([]pcsc.RawReader{rowB}, map[string]*obsCard{rowB.Name: {iccid: obsCardB, mcc: "234", mnc: "20"}}, nil)

	waitFor(t, 3*time.Second, func() bool {
		snaps := mgr.Snapshots()
		return len(snaps) == 1 && !snaps[0].CardPresent && snaps[0].ICCID == "" && snaps[0].State == gateway.StateEmpty && obs.Status().FullRecoveryCount == 1
	}, "empty slot after B removed during fault")

	cancel()
	<-done
}

func TestStage3AObserverSustainedFailureBackoff(t *testing.T) {
	st, err := store.OpenV2(filepath.Join(t.TempDir(), "v2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b := newObsBackend()
	svc := pcsc.NewWithBackend(b)
	mgr := gateway.NewReaderManager(st, svc, gateway.ReaderManagerOptions{
		EngineFactory: func(h mobilecore.Host) gateway.VoWiFiEngine { return noopEngine{host: h} },
	})
	defer mgr.Close()

	var syncFailLeft atomic.Int32
	syncFailLeft.Store(2)
	rec := &faultInjectingMgr{inner: mgr, failNextSwap: true, syncFailLeft: &syncFailLeft}
	obs := NewObserver(svc, rec, ObserverOptions{BaseBackoff: 30 * time.Millisecond, MaxBackoff: 90 * time.Millisecond})

	rowA := obsRow(1, true)
	b.set([]pcsc.RawReader{rowA}, map[string]*obsCard{rowA.Name: {iccid: obsCardA, mcc: "310", mnc: "280"}}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- obs.Run(ctx) }()

	waitFor(t, 2*time.Second, func() bool {
		snaps := mgr.Snapshots()
		return len(snaps) == 1 && snaps[0].ICCID == obsCardA
	}, "card A loaded")

	rowB := obsRow(3, true)
	b.set([]pcsc.RawReader{rowB}, map[string]*obsCard{rowB.Name: {iccid: obsCardB, mcc: "234", mnc: "20"}}, nil)

	waitFor(t, 3*time.Second, func() bool {
		snaps := mgr.Snapshots()
		return len(snaps) == 1 && snaps[0].ICCID == obsCardB && obs.Status().FullRecoveryCount == 1 && !obs.Status().Degraded
	}, "recovered after sustained failures")

	if got := rec.syncCalls.Load(); got < 3 {
		t.Fatalf("expected >=3 sync attempts (2 transient failures + 1 success), got %d", got)
	}
	cancel()
	<-done
}

func TestStage3AObserverSamplingErrorPreservesPrev(t *testing.T) {
	st, err := store.OpenV2(filepath.Join(t.TempDir(), "v2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b := newObsBackend()
	svc := pcsc.NewWithBackend(b)
	mgr := gateway.NewReaderManager(st, svc, gateway.ReaderManagerOptions{
		EngineFactory: func(h mobilecore.Host) gateway.VoWiFiEngine { return noopEngine{host: h} },
	})
	defer mgr.Close()

	obs := NewObserver(svc, mgr, ObserverOptions{BaseBackoff: 30 * time.Millisecond, MaxBackoff: 100 * time.Millisecond})
	rowA := obsRow(1, true)
	b.set([]pcsc.RawReader{rowA}, map[string]*obsCard{rowA.Name: {iccid: obsCardA, mcc: "310", mnc: "280"}}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- obs.Run(ctx) }()

	waitFor(t, 2*time.Second, func() bool {
		snaps := mgr.Snapshots()
		return len(snaps) == 1 && snaps[0].ICCID == obsCardA && snaps[0].State == gateway.StateStandby
	}, "initial A")

	// Inject a sampling failure: MUST degrade without emptying or disconnecting slot A.
	b.set(nil, nil, errors.New("mock pcsc transport offline"))
	waitFor(t, 2*time.Second, func() bool { return obs.Status().Degraded }, "degraded on sampling error")
	snaps := mgr.Snapshots()
	if len(snaps) != 1 || snaps[0].ICCID != obsCardA || snaps[0].State != gateway.StateStandby {
		t.Fatalf("sampling error must not clear prev slot state, got %+v", snaps)
	}
	cancel()
	<-done
}

func TestStage3AObserverNoPINRetry(t *testing.T) {
	if IsRecoverableObservationError(errors.New("pcsc: PIN verification blocked")) {
		t.Fatal("PIN error must never be treated as recoverable")
	}
	if IsRecoverableObservationError(pcsc.ErrCardChanged) {
		t.Fatal("card changed error must never be treated as recoverable")
	}
	if IsRecoverableObservationError(gateway.ErrDuplicateICCID) {
		t.Fatal("duplicate ICCID must never be treated as recoverable")
	}
	if !IsRecoverableObservationError(errors.New("database is locked")) {
		t.Fatal("database is locked should be treated as recoverable")
	}
	// Real SQLite CHECK / UNIQUE / FOREIGN KEY constraints must remain non-recoverable.
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "constraints.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`PRAGMA foreign_keys = ON;
		CREATE TABLE p (id INTEGER PRIMARY KEY CHECK (id > 0));
		CREATE TABLE c (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES p(id));
		INSERT INTO p(id) VALUES (1);`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		sql  string
	}{
		{"check", `INSERT INTO p(id) VALUES (0)`},
		{"unique", `INSERT INTO p(id) VALUES (1)`},
		{"foreign_key", `INSERT INTO c(id, pid) VALUES (1, 99)`},
	} {
		_, cErr := db.Exec(tc.sql)
		if cErr == nil {
			t.Fatalf("%s constraint did not fail", tc.name)
		}
		if IsRecoverableObservationError(cErr) {
			t.Fatalf("%s constraint error must not be recoverable: %v", tc.name, cErr)
		}
	}

	stub := &stubSnapMgr{watchErr: errors.New("pcsc: PIN verification failed")}
	obs := NewObserver(pcsc.NewWithBackend(newObsBackend()), stub, ObserverOptions{})
	if d := obs.handleBatch(context.Background(), nil, []pcsc.RawReader{obsRow(1, true)}); d != 0 {
		t.Fatalf("expected 0 recovery delay on PIN error, got %v", d)
	}
	if obs.Status().NeedsFullSync || obs.Status().Degraded {
		t.Fatalf("PIN error must not schedule full recovery: %+v", obs.Status())
	}
}

type stubSnapMgr struct {
	watchErr error
	syncs    atomic.Int32
}

func (s *stubSnapMgr) HandleWatchEvent(context.Context, pcsc.WatchEvent) error { return s.watchErr }
func (s *stubSnapMgr) SyncSnapshot(context.Context, []pcsc.RawReader) error {
	s.syncs.Add(1)
	return nil
}

type faultInjectingMgr struct {
	inner        *gateway.ReaderManager
	mu           sync.Mutex
	failNextSwap bool
	onFail       func()
	syncFailLeft *atomic.Int32
	syncCalls    atomic.Int32
}

func (f *faultInjectingMgr) HandleWatchEvent(ctx context.Context, ev pcsc.WatchEvent) error {
	if ev.Type == pcsc.WatchCardSwapped {
		f.mu.Lock()
		fail := f.failNextSwap
		cb := f.onFail
		if fail {
			f.failNextSwap = false
		}
		f.mu.Unlock()
		if fail {
			if cb != nil {
				cb()
			}
			return errors.New("database is locked (SQLITE_BUSY)")
		}
	}
	return f.inner.HandleWatchEvent(ctx, ev)
}

func (f *faultInjectingMgr) SyncSnapshot(ctx context.Context, raw []pcsc.RawReader) error {
	f.syncCalls.Add(1)
	if f.syncFailLeft != nil && f.syncFailLeft.Load() > 0 {
		f.syncFailLeft.Add(-1)
		return errors.New("database is locked (SQLITE_BUSY)")
	}
	return f.inner.SyncSnapshot(ctx, raw)
}

func TestStage3AObserverRealReaderManagerWriteFaultRecovery(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "v2.db")
	st, err := store.OpenV2(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rawDB, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(2000)")
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	b := newObsBackend()
	svc := pcsc.NewWithBackend(b)
	mgr := gateway.NewReaderManager(st, svc, gateway.ReaderManagerOptions{
		EngineFactory: func(h mobilecore.Host) gateway.VoWiFiEngine { return noopEngine{host: h} },
	})
	defer mgr.Close()

	// Real *gateway.ReaderManager directly — no faultInjectingMgr wrapper.
	obs := NewObserver(svc, mgr, ObserverOptions{BaseBackoff: 40 * time.Millisecond, MaxBackoff: 120 * time.Millisecond})

	rowA := obsRow(1, true)
	b.set([]pcsc.RawReader{rowA}, map[string]*obsCard{rowA.Name: {iccid: obsCardA, mcc: "310", mnc: "280"}}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- obs.Run(ctx) }()

	waitFor(t, 2*time.Second, func() bool {
		snaps := mgr.Snapshots()
		return len(snaps) == 1 && snaps[0].ICCID == obsCardA && snaps[0].State == gateway.StateStandby
	}, "initial card A standby")

	// Inject a real SQLite trigger fault on readers table updates.
	if _, err := rawDB.Exec(`CREATE TRIGGER stage3a_tmp_fail BEFORE UPDATE ON readers BEGIN SELECT RAISE(ABORT, 'stage3a temporary write fault'); END`); err != nil {
		t.Fatal(err)
	}
	triggerActive := true
	defer func() {
		if triggerActive {
			_, _ = rawDB.Exec(`DROP TRIGGER IF EXISTS stage3a_tmp_fail`)
		}
	}()

	// Swap A -> B while trigger rejects reader updates.
	rowB := obsRow(3, true)
	b.set([]pcsc.RawReader{rowB}, map[string]*obsCard{rowB.Name: {iccid: obsCardB, mcc: "234", mnc: "20"}}, nil)

	waitFor(t, 3*time.Second, func() bool {
		st := obs.Status()
		snaps := mgr.Snapshots()
		return st.NeedsFullSync && st.Degraded && len(snaps) == 1 && snaps[0].ICCID == "" && snaps[0].State == gateway.StateCardIdentityUnknown
	}, "real ReaderManager failedObservation revokes A and Observer enters full recovery")

	// Lift the temporary write fault WITHOUT changing card B or re-inserting it.
	if _, err := rawDB.Exec(`DROP TRIGGER stage3a_tmp_fail`); err != nil {
		t.Fatal(err)
	}
	triggerActive = false

	waitFor(t, 3*time.Second, func() bool {
		snaps := mgr.Snapshots()
		st := obs.Status()
		return len(snaps) == 1 && snaps[0].ICCID == obsCardB && snaps[0].State == gateway.StateStandby && st.FullRecoveryCount >= 1 && !st.Degraded && !st.NeedsFullSync
	}, "real Observer recovers unchanged card B via fresh SyncSnapshot")

	ver := mgr.Snapshots()[0].SlotVersion
	if err := mgr.SyncSnapshot(context.Background(), []pcsc.RawReader{rowB}); err != nil {
		t.Fatal(err)
	}
	if got := mgr.Snapshots()[0].SlotVersion; got != ver {
		t.Fatalf("identical full sync changed slot_version %q -> %q", ver, got)
	}

	cancel()
	<-done
}

func TestStage3AObserverRealReaderManagerBRemovedRecovery(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "v2.db")
	st, err := store.OpenV2(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rawDB, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(2000)")
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	b := newObsBackend()
	svc := pcsc.NewWithBackend(b)
	mgr := gateway.NewReaderManager(st, svc, gateway.ReaderManagerOptions{
		EngineFactory: func(h mobilecore.Host) gateway.VoWiFiEngine { return noopEngine{host: h} },
	})
	defer mgr.Close()

	obs := NewObserver(svc, mgr, ObserverOptions{BaseBackoff: 40 * time.Millisecond, MaxBackoff: 120 * time.Millisecond})

	rowA := obsRow(1, true)
	b.set([]pcsc.RawReader{rowA}, map[string]*obsCard{rowA.Name: {iccid: obsCardA, mcc: "310", mnc: "280"}}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- obs.Run(ctx) }()

	waitFor(t, 2*time.Second, func() bool {
		snaps := mgr.Snapshots()
		return len(snaps) == 1 && snaps[0].ICCID == obsCardA && snaps[0].State == gateway.StateStandby
	}, "initial card A standby")

	if _, err := rawDB.Exec(`CREATE TRIGGER stage3a_tmp_fail BEFORE UPDATE ON readers BEGIN SELECT RAISE(ABORT, 'stage3a temporary write fault'); END`); err != nil {
		t.Fatal(err)
	}
	triggerActive := true
	defer func() {
		if triggerActive {
			_, _ = rawDB.Exec(`DROP TRIGGER IF EXISTS stage3a_tmp_fail`)
		}
	}()

	rowB := obsRow(3, true)
	b.set([]pcsc.RawReader{rowB}, map[string]*obsCard{rowB.Name: {iccid: obsCardB, mcc: "234", mnc: "20"}}, nil)

	waitFor(t, 3*time.Second, func() bool {
		st := obs.Status()
		snaps := mgr.Snapshots()
		return st.NeedsFullSync && st.Degraded && len(snaps) == 1 && snaps[0].ICCID == "" && snaps[0].State == gateway.StateCardIdentityUnknown
	}, "real ReaderManager failedObservation revokes A on swap fault")

	// Remove card B before lifting the temporary write fault.
	b.set([]pcsc.RawReader{obsRow(4, false)}, nil, nil)
	if _, err := rawDB.Exec(`DROP TRIGGER stage3a_tmp_fail`); err != nil {
		t.Fatal(err)
	}
	triggerActive = false

	waitFor(t, 3*time.Second, func() bool {
		snaps := mgr.Snapshots()
		st := obs.Status()
		return len(snaps) == 1 && !snaps[0].CardPresent && snaps[0].ICCID == "" && snaps[0].State == gateway.StateEmpty && st.FullRecoveryCount >= 1 && !st.Degraded && !st.NeedsFullSync
	}, "real Observer recovers empty slot after B removed during fault")

	cancel()
	<-done
}

func TestStage3AObserverBatchRevocationOnHeadWriteFault(t *testing.T) {
	for _, tc := range []struct {
		name      string
		scene     int
		fault     bool
		wantState gateway.ReaderState
	}{
		{"control", 3, false, gateway.StateDisconnected},
		{"reader_detached", 3, true, gateway.StateDisconnected},
		{"card_removed", 2, true, gateway.StateEmpty},
		{"card_changed", 1, true, gateway.StateStandby},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			path := filepath.Join(t.TempDir(), "batch.db")
			st, err := store.OpenV2(path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			h := simdev.NewHarness(st)
			if err := h.SeedDemoStore(); err != nil {
				t.Fatal(err)
			}
			m := gateway.NewReaderManager(st, h.PCSC, gateway.ReaderManagerOptions{
				EngineFactory: h.EngineFactory(),
				ESIM:          h.ESIM,
				Proxies:       h.Proxies,
			})
			defer m.Close()
			obs := NewObserver(h.PCSC, m, ObserverOptions{})
			prev, err := h.Backend.ListReaders(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if obs.handleBatch(ctx, nil, prev) != 0 {
				t.Fatal("initial sync failed")
			}
			a, err := m.Snapshot("rdr-demo-01")
			if err != nil || a.State != gateway.StateReady || a.ICCID != simdev.CardAICCID || !a.Registered {
				t.Fatalf("fixture state=%s registered=%v: %v", a.State, a.Registered, err)
			}
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if tc.fault {
				if _, err := db.Exec(`CREATE TRIGGER stage3a_meta BEFORE INSERT ON readers WHEN NEW.usb_path='1-12' BEGIN SELECT RAISE(ABORT,'test metadata write fault'); END`); err != nil {
					t.Fatal(err)
				}
			}
			if err := h.ApplyScenario(ctx, tc.scene); err != nil {
				t.Fatal(err)
			}
			cur, err := h.Backend.ListReaders(ctx)
			if err != nil {
				t.Fatal(err)
			}
			cur = append([]pcsc.RawReader{{Name: "TEST 04 00", USBPath: "1-12", SerialNo: "TEST04", SlotKnown: true}}, cur...)
			events := pcsc.DiffReaderSnapshots(prev, cur)
			if len(events) < 2 || events[0].Type != pcsc.WatchReaderAdded {
				t.Fatal("missing head event")
			}
			delay := obs.handleBatch(ctx, prev, cur)
			if (delay > 0) != tc.fault || obs.Status().NeedsFullSync != tc.fault {
				t.Fatalf("invalid recovery status: delay=%v status=%+v", delay, obs.Status())
			}
			if tc.fault && obs.Status().ConsecutiveFailures != 1 {
				t.Fatalf("expected exactly 1 failure counted per batch, got %d", obs.Status().ConsecutiveFailures)
			}
			b, err := m.Snapshot(a.ReaderID)
			if err != nil {
				t.Fatal(err)
			}
			if b.OpGen <= a.OpGen || b.ICCID == a.ICCID || b.Registered || b.State != tc.wantState {
				t.Fatalf("batch did not revoke A immediately: wantState=%s got state=%s registered=%v iccid=%q gen=%d->%d",
					tc.wantState, b.State, b.Registered, b.ICCID, a.OpGen, b.OpGen)
			}
			if tc.fault {
				if _, err := db.Exec(`DROP TRIGGER stage3a_meta`); err != nil {
					t.Fatal(err)
				}
				fresh, err := h.Backend.ListReaders(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if obs.handleBatch(ctx, cur, fresh) != 0 || obs.Status().FullRecoveryCount != 1 {
					t.Fatalf("expected single fresh recovery, status=%+v", obs.Status())
				}
				after, err := m.Snapshot(a.ReaderID)
				if err != nil || after.ICCID == a.ICCID || after.Registered || after.State != tc.wantState {
					t.Fatalf("unexpected post-recovery state=%+v err=%v", after, err)
				}
			}
		})
	}
}
