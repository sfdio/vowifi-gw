package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestV2StoreOperationalCRUD(t *testing.T) {
	ctx := context.Background()
	v2, err := OpenV2(filepath.Join(t.TempDir(), "ops.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()

	// 1. Reader serial -> USB in-place upgrade preserves ID, IMEI, display name, and reader SIP extension.
	r1, err := v2.UpsertObservedReader(Reader{
		SerialNo:    "SN1",
		SlotNo:      0,
		ReaderName:  "AK9563 00 00",
		DisplayName: "Desk Slot",
		DefaultIMEI: "354912000000008",
	})
	if err != nil {
		t.Fatal(err)
	}
	ext, err := v2.EnsureReaderDefaultSIPExtension(r1.ID)
	if err != nil {
		t.Fatal(err)
	}
	extAgain, err := v2.EnsureReaderDefaultSIPExtension(r1.ID)
	if err != nil || extAgain.ID != ext.ID {
		t.Fatalf("expected idempotent reader ext, got %+v vs %+v err=%v", ext, extAgain, err)
	}
	r2, err := v2.UpsertObservedReader(Reader{
		USBPath:    "1-9",
		SerialNo:   "SN1",
		SlotNo:     0,
		ReaderName: "AK9563 01 00",
	})
	if err != nil {
		t.Fatal(err)
	}
	if r2.ID != r1.ID || r2.ReaderKey != "usb:1-9#0" || r2.DefaultIMEI != r1.DefaultIMEI || r2.DisplayName != "Desk Slot" {
		t.Fatalf("expected in-place reader upgrade preserving config, got %+v (old %+v)", r2, r1)
	}
	if gotExt, err := v2.GetReaderDefaultSIPExtension(r2.ID); err != nil || gotExt.ID != ext.ID {
		t.Fatalf("reader SIP extension lost on upgrade: %+v err=%v", gotExt, err)
	}

	// 2. eUICC + ReplaceESIMProfiles cache.
	if _, err := v2.UpsertEUICC(EUICC{EID: "89049032000000000000000000000001", LastReaderID: r2.ID, FreeNVMem: 512000}); err != nil {
		t.Fatal(err)
	}
	if err := v2.ReplaceESIMProfiles("89049032000000000000000000000001", []ESIMProfile{
		{ICCID: "89000000000000000001", State: "enabled", Nickname: "US"},
		{ICCID: "89000000000000000002", State: "disabled", Nickname: "UK"},
	}); err != nil {
		t.Fatal(err)
	}
	profs, err := v2.ListESIMProfiles("89049032000000000000000000000001")
	if err != nil || len(profs) != 2 {
		t.Fatalf("expected 2 profiles, got %+v err=%v", profs, err)
	}
	if err := v2.ReplaceESIMProfiles("89049032000000000000000000000001", nil); err != nil {
		t.Fatal(err)
	}
	if profs, err := v2.ListESIMProfiles("89049032000000000000000000000001"); err != nil || len(profs) != 0 {
		t.Fatalf("expected 0 profiles after replace, got %+v err=%v", profs, err)
	}

	// 3. Messages + Calls + unread + dedup.
	cardA := "89000000000000000001"
	_, _ = v2.UpsertSimCard(SimCard{ICCID: cardA, Name: "CardA"})
	m1, ins, err := v2.SaveMessage(V2Message{CardICCID: cardA, ReaderID: r2.ID, Direction: "in", Peer: "100", Body: "hi", Status: "received", DedupKey: "dk1"})
	if err != nil || !ins || m1.PersistedAt.IsZero() {
		t.Fatalf("SaveMessage failed: %+v ins=%v err=%v", m1, ins, err)
	}
	if _, ins2, err := v2.SaveMessage(V2Message{CardICCID: cardA, Direction: "in", Peer: "100", Body: "hi", Status: "received", DedupKey: "dk1"}); err != nil || ins2 {
		t.Fatalf("expected dedup skip, ins=%v err=%v", ins2, err)
	}
	if cnt, err := v2.CountUnreadMessages(); err != nil || cnt != 1 {
		t.Fatalf("expected 1 unread, got %d err=%v", cnt, err)
	}
	if err := v2.MarkMessagesRead(cardA); err != nil {
		t.Fatal(err)
	}
	if cnt, _ := v2.CountUnreadMessages(); cnt != 0 {
		t.Fatalf("expected 0 unread after mark read, got %d", cnt)
	}
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(2 * time.Second)
	t2 := t1.Add(15 * time.Second)
	if _, err := v2.UpsertCall(V2CallRecord{CardICCID: cardA, ReaderID: r2.ID, CallID: "c1", Direction: "out", Peer: "+1800", State: "active", StartedAt: t0, AnsweredAt: &t1}); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.UpsertCall(V2CallRecord{CardICCID: cardA, ReaderID: r2.ID, CallID: "c1", Direction: "out", Peer: "+1800", State: "ended", StartedAt: t2, EndedAt: &t2}); err != nil {
		t.Fatal(err)
	}
	calls, err := v2.ListCalls(cardA, 10)
	if err != nil || len(calls) != 1 || calls[0].DurationSec != 15 {
		t.Fatalf("expected duration 15s, got %+v err=%v", calls, err)
	}

	// 4. SweepAllSMSParts skips unassigned:* quarantined buckets.
	when := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	if _, err := v2.SaveSMSPart(ctx, SMSPart{CardICCID: cardA, MessageID: "p1", Sender: "123", RefBits: 8, Ref: 1, Total: 2, Seq: 1, Content: "A"}, when, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.db.Exec(`INSERT INTO sms_parts (card_iccid, sim, message_id, sender, ref, total, seq, content, received_at) VALUES ('unassigned:L1','L1','q1','123',1,2,1,'Q',?)`, when.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	msgs, err := v2.SweepAllSMSParts(ctx, when.Add(time.Hour), time.Minute)
	if err != nil || len(msgs) != 1 || msgs[0].LineID != cardA {
		t.Fatalf("expected only active card swept, got %+v err=%v", msgs, err)
	}

	// 5. Card SIP extension priority ordering + conflict resolution.
	cExt2, err := v2.CreateSIPExtension(SIPExtension{Username: "2002", Password: "p2", BindType: "card", CardICCID: cardA, Priority: 20, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	cExt1, err := v2.CreateSIPExtension(SIPExtension{Username: "2001", Password: "p1", BindType: "card", CardICCID: cardA, Priority: 10, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	ordered, err := v2.ListSIPExtensionsForCard(cardA)
	if err != nil || len(ordered) != 2 || ordered[0].ID != cExt1.ID || ordered[1].ID != cExt2.ID {
		t.Fatalf("expected priority ASC order, got %+v err=%v", ordered, err)
	}

	// 6. Proxy DeleteProxy keeps proxy_mode='proxy' and clears proxy_id (Strategy A safe).
	px, err := v2.CreateProxy(Proxy{Name: "US", Protocol: "socks", OutboundJSON: `{"type":"direct"}`, Country: "us", LocalPort: 24001, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	pm := "proxy"
	pid := px.ID
	if _, err := v2.UpdateSimCardPolicy(cardA, 1, SimCardPolicyPatch{ProxyMode: &pm, ProxyID: &pid}); err != nil {
		t.Fatal(err)
	}
	if err := v2.DeleteProxy(px.ID); err != nil {
		t.Fatal(err)
	}
	cardAfter, err := v2.GetSimCard(cardA)
	if err != nil || cardAfter.ProxyMode != "proxy" || cardAfter.ProxyID != "" {
		t.Fatalf("expected proxy_mode='proxy' and empty proxy_id after DeleteProxy, got %+v err=%v", cardAfter, err)
	}
	if _, err := v2.GetProxy(px.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// 7. ResolveMigrationConflict clears needs_review and marks conflicts resolved.
	if _, err := v2.db.Exec(`UPDATE sim_cards SET needs_review=1, auto_start=0 WHERE iccid=?`, cardA); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.db.Exec(`INSERT INTO migration_conflicts (iccid, legacy_line_id, conflict_fields, snapshot_json, created_at) VALUES (?,?,?,?,?)`, cardA, "L1", `["pin"]`, `{}`, when.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	yes := true
	resolved, err := v2.ResolveMigrationConflict(cardA, cardAfter.PolicyVersion, SimCardPolicyPatch{AutoStart: &yes})
	if err != nil || resolved.NeedsReview || !resolved.AutoStart {
		t.Fatalf("ResolveMigrationConflict failed: %+v err=%v", resolved, err)
	}
	confs, err := v2.ListMigrationConflicts(cardA)
	if err != nil || len(confs) != 1 || !confs[0].Resolved {
		t.Fatalf("expected conflict marked resolved, got %+v err=%v", confs, err)
	}
}

func TestStage2CSaveEUICCOverviewAtomicAndNoEIDOverwrite(t *testing.T) {
	v2, err := OpenV2(filepath.Join(t.TempDir(), "eid.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()

	const (
		eidA   = "89049032000000000000000000000001"
		eidB   = "89049032000000000000000000000002"
		cardNo = "89012804332291776571"
		cardB  = "89012804332291776572"
		stubID = "89012804332291776573"
	)
	if _, err := v2.UpsertSimCard(SimCard{ICCID: cardNo, MCC: "310", ProxyMode: "direct"}); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.UpsertSimCard(SimCard{ICCID: cardB, MCC: "310", ProxyMode: "direct"}); err != nil {
		t.Fatal(err)
	}
	if err := v2.LinkCardEID(cardB, eidB); err != nil {
		t.Fatal(err)
	}
	// Direct LinkCardEID must not overwrite an existing non-empty EID.
	if err := v2.LinkCardEID(cardB, eidA); err != nil {
		t.Fatal(err)
	}
	if c, err := v2.GetSimCard(cardB); err != nil || c.EID != eidB {
		t.Fatalf("expected cardB EID preserved as %s, got %+v err=%v", eidB, c, err)
	}

	now := time.Now().UTC()
	if err := v2.SaveEUICCOverview(EUICC{EID: eidA, FreeNVMem: 4096, LastSyncedAt: &now}, true, []ESIMProfile{
		{ICCID: cardNo, State: "ENABLED", Nickname: "FillMe"},
		{ICCID: cardB, State: "disabled", Nickname: "DifferentChip"},
		{ICCID: stubID, State: "disabled", Nickname: "Unseen"},
	}); err != nil {
		t.Fatal(err)
	}
	if eu, err := v2.GetEUICC(eidA); err != nil || eu.FreeNVMem != 4096 {
		t.Fatalf("expected euicc saved, got %+v err=%v", eu, err)
	}
	profs, err := v2.ListESIMProfiles(eidA)
	if err != nil || len(profs) != 3 {
		t.Fatalf("expected 3 cached profiles, got %+v err=%v", profs, err)
	}
	if c, err := v2.GetSimCard(cardNo); err != nil || c.EID != eidA {
		t.Fatalf("expected empty card EID filled with %s, got %+v err=%v", eidA, c, err)
	}
	if c, err := v2.GetSimCard(cardB); err != nil || c.EID != eidB {
		t.Fatalf("expected SaveEUICCOverview not to overwrite cardB EID %s, got %+v err=%v", eidB, c, err)
	}
	if _, err := v2.GetSimCard(stubID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected no stub sim_cards row inserted for unseen profile, got err=%v", err)
	}
}

func TestStage2DProfileCacheRejectsMissingDuplicateAndUnknownState(t *testing.T) {
	v2, err := OpenV2(filepath.Join(t.TempDir(), "profiles.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()

	const eid = "89049032000000000000000000000001"
	baseline := []ESIMProfile{
		{ICCID: "89012804332291776571", State: "enabled", Nickname: "Primary"},
		{ICCID: "89012804332291776572", State: "disabled", Nickname: "Backup"},
	}
	if err := v2.SaveEUICCOverview(EUICC{EID: eid}, true, baseline); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		profiles []ESIMProfile
	}{
		{"missing_iccid", []ESIMProfile{{ICCID: "", State: "enabled"}}},
		{"duplicate_iccid", []ESIMProfile{
			{ICCID: "89012804332291776571", State: "enabled"},
			{ICCID: "89012804332291776571", State: "disabled"},
		}},
		{"unknown_state", []ESIMProfile{{ICCID: "89012804332291776571", State: "unrecognized"}}},
	}
	for _, tc := range cases {
		if err := v2.SaveEUICCOverview(EUICC{EID: eid}, true, tc.profiles); err == nil {
			t.Fatalf("SaveEUICCOverview(%s): expected error", tc.name)
		}
		if err := v2.ReplaceESIMProfiles(eid, tc.profiles); err == nil {
			t.Fatalf("ReplaceESIMProfiles(%s): expected error", tc.name)
		}
		got, err := v2.ListESIMProfiles(eid)
		if err != nil || len(got) != 2 || got[0].State != "enabled" || got[1].State != "disabled" {
			t.Fatalf("%s corrupted cached profiles: %+v err=%v", tc.name, got, err)
		}
	}
	// Empty slice remains valid and clears cache.
	if err := v2.SaveEUICCOverview(EUICC{EID: eid}, true, []ESIMProfile{}); err != nil {
		t.Fatalf("expected valid empty slice to succeed, got %v", err)
	}
	if got, err := v2.ListESIMProfiles(eid); err != nil || len(got) != 0 {
		t.Fatalf("expected empty cache after valid [], got %+v err=%v", got, err)
	}
}
