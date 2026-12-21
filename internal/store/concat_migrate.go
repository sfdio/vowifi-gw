package store

import (
	"context"
	"database/sql"
	"fmt"
)

// migrateConcat brings sms_parts from any earlier layout to the one of this
// model (concatModelVersion, recorded in PRAGMA user_version) in one
// transaction:
//
//   - columns of later layouts are added (sender key, raw payload,
//     encoding);
//   - rows from before the sender key was normalized with the current
//     rules are re-keyed (their type of number was not kept: NormalizeSender);
//   - the grouping columns and indexes of the previous model (group_id,
//     standalone, complete) are dropped. Waiting parts keep waiting under
//     the new key; delivered parts keep their message and stay until their
//     retention ends.
//
// Independently of user_version, it adds sms.incomplete and
// sms_parts.ambiguous to databases that lack them, and marks waiting parts
// of unknown encoding ambiguous where their key has waiting parts of two or
// more known encodings (markWaitingAmbiguous).
func migrateConcat(ctx context.Context, db *sql.DB) error {
	var version int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version < concatModelVersion {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if err := upgradeParts(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version=%d`, concatModelVersion)); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	// sms.incomplete is checked by its column, not by user_version: a
	// database already at this version can still lack it (for example one
	// restored from a backup of an older table).
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := addSMSIncomplete(ctx, tx); err != nil {
		return err
	}
	if err := addPartsAmbiguous(ctx, tx); err != nil {
		return err
	}
	if err := markWaitingAmbiguous(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS sms_parts_received ON sms_parts(received_at);
CREATE INDEX IF NOT EXISTS sms_parts_assembled ON sms_parts(sim, assembled_id);
CREATE INDEX IF NOT EXISTS sms_parts_segment ON sms_parts(sim, sender_key, ref_bits, ref, total, seq);`)
	return err
}

func tableColumns(ctx context.Context, tx *sql.Tx, table string) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	have := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		have[name] = true
	}
	return have, rows.Err()
}

func upgradeParts(ctx context.Context, tx *sql.Tx) error {
	have, err := tableColumns(ctx, tx, "sms_parts")
	if err != nil {
		return err
	}
	for _, col := range []struct{ name, ddl string }{
		{"sender_key", `ALTER TABLE sms_parts ADD COLUMN sender_key TEXT NOT NULL DEFAULT ''`},
		{"alphabet", `ALTER TABLE sms_parts ADD COLUMN alphabet TEXT NOT NULL DEFAULT ''`},
		{"payload", `ALTER TABLE sms_parts ADD COLUMN payload BLOB`},
		{"lang_lock", `ALTER TABLE sms_parts ADD COLUMN lang_lock INTEGER NOT NULL DEFAULT -1`},
		{"lang_shift", `ALTER TABLE sms_parts ADD COLUMN lang_shift INTEGER NOT NULL DEFAULT -1`},
	} {
		if !have[col.name] {
			if _, err := tx.ExecContext(ctx, col.ddl); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS sms_parts_open; DROP INDEX IF EXISTS sms_parts_open_key; DROP INDEX IF EXISTS sms_parts_open_group; DROP INDEX IF EXISTS sms_parts_key;`); err != nil {
		return err
	}
	if !have["group_id"] {
		// From before the grouped model (or a new, empty table): the
		// sender key was computed with older rules, if at all.
		if err := rekeyParts(ctx, tx); err != nil {
			return err
		}
	}
	for _, col := range []string{"group_id", "standalone", "complete"} {
		if have[col] {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE sms_parts DROP COLUMN `+col); err != nil {
				return err
			}
		}
	}
	return nil
}

func rekeyParts(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT id, sender FROM sms_parts`)
	if err != nil {
		return err
	}
	keys := map[int64]string{}
	for rows.Next() {
		var id int64
		var sender string
		if err := rows.Scan(&id, &sender); err != nil {
			rows.Close()
			return err
		}
		keys[id] = NormalizeSender(sender)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for id, key := range keys {
		if _, err := tx.ExecContext(ctx, `UPDATE sms_parts SET sender_key=? WHERE id=?`, key, id); err != nil {
			return err
		}
	}
	return nil
}

// addSMSIncomplete adds sms.incomplete (1 on a reassembled message stored
// with parts missing). Rows from before it: a reassembled message that
// carries the marker. The flag is informational; no message is rewritten.
func addSMSIncomplete(ctx context.Context, tx *sql.Tx) error {
	have, err := tableColumns(ctx, tx, "sms")
	if err != nil || have["incomplete"] {
		return err
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE sms ADD COLUMN incomplete INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE sms SET incomplete=1 WHERE direction='in' AND substr(content, 1, ?)=? AND EXISTS (SELECT 1 FROM sms_parts WHERE sms_parts.sim=sms.sim AND sms_parts.assembled_id=sms.message_id)`, len([]rune(IncompleteMarker)), IncompleteMarker)
	return err
}

// addPartsAmbiguous adds sms_parts.ambiguous (see storedPart.ambiguous).
// Rows from before it start unmarked; markWaitingAmbiguous then marks what
// the waiting parts show.
func addPartsAmbiguous(ctx context.Context, tx *sql.Tx) error {
	have, err := tableColumns(ctx, tx, "sms_parts")
	if err != nil || have["ambiguous"] {
		return err
	}
	_, err = tx.ExecContext(ctx, `ALTER TABLE sms_parts ADD COLUMN ambiguous INTEGER NOT NULL DEFAULT 0`)
	return err
}

// markWaitingAmbiguous applies, at startup, the rule of markAmbiguous to
// the waiting parts of every key: where parts of two or more known
// encodings wait, or an unknown-encoding part is already marked, every
// waiting unknown-encoding part is marked. An earlier version kept no
// mark, so for its rows only what is still waiting can be seen: a part
// whose competing encoding already expired or completed under that version
// stays unmarked. Running it again changes nothing.
func markWaitingAmbiguous(ctx context.Context, tx *sql.Tx) error {
	waiting, err := loadParts(ctx, tx, `assembled_id=''`)
	if err != nil {
		return err
	}
	byKey := map[partKey][]storedPart{}
	var keys []partKey
	for _, p := range waiting {
		if _, ok := byKey[p.key]; !ok {
			keys = append(keys, p.key)
		}
		byKey[p.key] = append(byKey[p.key], p)
	}
	for _, k := range keys {
		for _, id := range toMarkAmbiguous(byKey[k]) {
			if _, err := tx.ExecContext(ctx, `UPDATE sms_parts SET ambiguous=1 WHERE id=?`, id); err != nil {
				return err
			}
		}
	}
	return nil
}
