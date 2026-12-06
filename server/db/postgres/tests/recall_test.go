package tests

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/tinode/chat/server/store/types"
)

// TestBE14ConcurrentEditAndRecallSerialization verifies Root-First FOR UPDATE locking
// across 50 concurrent rounds of MessageSave(replace:":root") vs MessageDeleteList(root).
// Every round must produce zero deadlocks and zero resurrected edits: either the edit
// commits before recall and is deleted atomically in the same recall, or recall commits
// first and the edit fails with ErrTargetDeleted (409).
func TestBE14ConcurrentEditAndRecallSerialization(t *testing.T) {
	topicName := testData.Topics[1].Id
	owner := types.ParseUid(testData.Users[1].Id)
	if owner.IsZero() {
		t.Fatal("failed to parse test user uid")
	}

	baseSeq := 50000
	baseDelID := 50000
	const rounds = 50

	for r := 0; r < rounds; r++ {
		rootSeq := baseSeq + r*10
		editSeq := rootSeq + 1
		delID := baseDelID + r

		now := time.Now().UTC()
		rootMsg := &types.Message{
			ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			SeqId:     rootSeq,
			Topic:     topicName,
			From:      owner.String(),
			Content:   fmt.Sprintf("root-%d", r),
		}
		if err := adp.MessageSave(rootMsg); err != nil {
			t.Fatalf("round %d: save root failed: %v", r, err)
		}

		editMsg := &types.Message{
			ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			SeqId:     editSeq,
			Topic:     topicName,
			From:      owner.String(),
			Head:      types.KVMap{"replace": fmt.Sprintf(":%d", rootSeq)},
			Content:   fmt.Sprintf("edit-%d", r),
		}
		editMsg.SetRejectReplaceOfDeleted(true)

		toDel := &types.DelMessage{
			ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			Topic:       topicName,
			DelId:       delID,
			Actor:       owner.String(),
			SeqIdRanges: []types.Range{{Low: rootSeq}},
		}
		toDel.SetRejectEmptyHardDelete(true)
		toDel.SetDeleteForSender(owner)
		toDel.SetNewerThan(now.Add(-120 * time.Second))
		toDel.SetUpdateHighWaterMarks(true)

		start := make(chan struct{})
		var wg sync.WaitGroup
		var editErr, delErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			editErr = adp.MessageSave(editMsg)
		}()
		go func() {
			defer wg.Done()
			<-start
			delErr = adp.MessageDeleteList(topicName, toDel)
		}()
		close(start)
		wg.Wait()

		if delErr != nil {
			t.Fatalf("round %d: unexpected recall error (possible deadlock): %v", r, delErr)
		}
		if editErr != nil && editErr != types.ErrTargetDeleted {
			t.Fatalf("round %d: unexpected edit error: %v", r, editErr)
		}

		// Assert ZERO surviving (non-deleted) rows in this root/edit pair.
		var liveCount int
		if err := db.QueryRow(ctx,
			"SELECT COUNT(*) FROM messages WHERE topic=$1 AND seqid IN ($2,$3) AND deletedat IS NULL",
			topicName, rootSeq, editSeq).Scan(&liveCount); err != nil {
			t.Fatalf("round %d: count live failed: %v", r, err)
		}
		if liveCount != 0 {
			t.Fatalf("round %d: resurrection detected! liveCount=%d (editErr=%v)", r, liveCount, editErr)
		}
	}
}

// TestP001NestedNoncanonicalAndLegacyEditChains verifies P0-01 edit-chain completeness:
//   1. Nested online edits (edit-of-edit) and non-canonical replace strings canonicalize to root
//      and reject malformed or unauthorized replace references.
//   2. Legacy pre-existing DB rows with deep nested non-canonical replace chains resolve to
//      canonical root, enforce root ownership and root age, and recall completely & atomically.
//   3. Legacy cross-user forged child edits cannot let a non-owner recall the root or let the
//      root author erase another user's row.
//   4. 50 concurrent rounds of nested/non-canonical edit vs recall produce 0 deadlocks and 0 resurrections.
func TestP001NestedNoncanonicalAndLegacyEditChains(t *testing.T) {
	topicName := testData.Topics[1].Id
	alice := types.ParseUid(testData.Users[1].Id)
	bob := types.ParseUid(testData.Users[2].Id)
	if alice.IsZero() || bob.IsZero() {
		t.Fatal("failed to parse test user uids")
	}

	t.Run("online_nested_and_noncanonical_canonicalization", func(t *testing.T) {
		now := time.Now().UTC()
		rSeq := 61000
		e1Seq := 61001
		e2Seq := 61002
		e3Seq := 61003

		saveMsg := func(seq int, from types.Uid, head types.KVMap, strict bool) error {
			m := &types.Message{
				ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
				SeqId:     seq,
				Topic:     topicName,
				From:      from.String(),
				Head:      head,
				Content:   fmt.Sprintf("msg-%d", seq),
			}
			m.SetRejectReplaceOfDeleted(strict)
			return adp.MessageSave(m)
		}

		if err := saveMsg(rSeq, alice, nil, true); err != nil {
			t.Fatalf("save root: %v", err)
		}
		// Malformed replace strings must fail with ErrMalformed.
		for _, bad := range []any{":0", ":-5", ":abc", "61000", ":99999999999", 61000} {
			if err := saveMsg(e1Seq, alice, types.KVMap{"replace": bad}, true); err != types.ErrMalformed {
				t.Fatalf("replace=%v: got %v, want ErrMalformed", bad, err)
			}
		}
		// Non-canonical replace ":061000" targeting root -> canonicalized to ":61000".
		e1 := &types.Message{
			ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			SeqId:     e1Seq,
			Topic:     topicName,
			From:      alice.String(),
			Head:      types.KVMap{"replace": fmt.Sprintf(":0%d", rSeq)},
			Content:   "e1",
		}
		e1.SetRejectReplaceOfDeleted(true)
		if err := adp.MessageSave(e1); err != nil {
			t.Fatalf("save e1: %v", err)
		}
		if got := e1.Head["replace"]; got != fmt.Sprintf(":%d", rSeq) {
			t.Fatalf("e1 head.replace not canonicalized: got %v, want :%d", got, rSeq)
		}
		// Nested edit targeting e1 with non-canonical ":+061001" -> walks e1 -> root, canonicalizes to ":61000".
		e2 := &types.Message{
			ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			SeqId:     e2Seq,
			Topic:     topicName,
			From:      alice.String(),
			Head:      types.KVMap{"replace": fmt.Sprintf(":+0%d", e1Seq)},
			Content:   "e2",
		}
		e2.SetRejectReplaceOfDeleted(true)
		if err := adp.MessageSave(e2); err != nil {
			t.Fatalf("save e2: %v", err)
		}
		if got := e2.Head["replace"]; got != fmt.Sprintf(":%d", rSeq) {
			t.Fatalf("e2 head.replace not canonicalized to root: got %v, want :%d", got, rSeq)
		}
		// Non-owner Bob cannot edit nested e2 -> ErrPermissionDenied.
		if err := saveMsg(e3Seq, bob, types.KVMap{"replace": fmt.Sprintf(":%d", e2Seq)}, true); err != types.ErrPermissionDenied {
			t.Fatalf("bob nested edit: got %v, want ErrPermissionDenied", err)
		}
		// Recall via leaf e2 atomically deletes {rSeq, e1Seq, e2Seq} with root_seq = rSeq.
		toDel := &types.DelMessage{
			ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			Topic:       topicName,
			DelId:       61001,
			Actor:       alice.String(),
			SeqIdRanges: []types.Range{{Low: e2Seq}},
		}
		toDel.SetRejectEmptyHardDelete(true)
		toDel.SetDeleteForSender(alice)
		toDel.SetNewerThan(now.Add(-120 * time.Second))
		toDel.SetUpdateHighWaterMarks(true)
		if err := adp.MessageDeleteList(topicName, toDel); err != nil {
			t.Fatalf("recall nested chain: %v", err)
		}
		if toDel.RootSeq != rSeq {
			t.Fatalf("got RootSeq=%d, want %d", toDel.RootSeq, rSeq)
		}
		var live int
		if err := db.QueryRow(ctx,
			"SELECT COUNT(*) FROM messages WHERE topic=$1 AND seqid IN ($2,$3,$4) AND deletedat IS NULL",
			topicName, rSeq, e1Seq, e2Seq).Scan(&live); err != nil {
			t.Fatal(err)
		}
		if live != 0 {
			t.Fatalf("expected 0 live rows, got %d", live)
		}
		// Late nested edit targeting already-deleted e2 must fail with ErrTargetDeleted.
		if err := saveMsg(e3Seq, alice, types.KVMap{"replace": fmt.Sprintf(":%d", e2Seq)}, true); err != types.ErrTargetDeleted {
			t.Fatalf("late nested edit: got %v, want ErrTargetDeleted", err)
		}
	})

	t.Run("legacy_deep_nested_noncanonical_chain_age_owner_and_atomic_recall", func(t *testing.T) {
		now := time.Now().UTC()
		rSeq := 62000
		l1Seq := 62001
		l2Seq := 62002
		l3Seq := 62003
		aliceInt := decodeUid(testData.Users[1].Id)

		// Insert raw legacy nested non-canonical chain directly into Postgres:
		// 62000 <- ":062000" (62001) <- ":+062001" (62002) <- ": 62002 " (62003)
		for _, row := range []struct {
			seq  int
			ts   time.Time
			head string
		}{
			{rSeq, now.Add(-180 * time.Second), `{}`},
			{l1Seq, now, fmt.Sprintf(`{"replace":":0%d"}`, rSeq)},
			{l2Seq, now, fmt.Sprintf(`{"replace":":+0%d"}`, l1Seq)},
			{l3Seq, now, fmt.Sprintf(`{"replace":": %d "}`, l2Seq)},
		} {
			if _, err := db.Exec(ctx,
				`INSERT INTO messages(createdat,updatedat,seqid,topic,"from",head,content) VALUES($1,$1,$2,$3,$4,$5::json,'"legacy"'::json)`,
				row.ts, row.seq, topicName, aliceInt, row.head); err != nil {
				t.Fatalf("insert legacy row %d: %v", row.seq, err)
			}
		}

		// 1. Non-owner Bob recalling leaf l3Seq -> ErrPermissionDenied (403) BEFORE age check!
		delBob := &types.DelMessage{
			ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			Topic:       topicName,
			DelId:       62001,
			Actor:       bob.String(),
			SeqIdRanges: []types.Range{{Low: l3Seq}},
		}
		delBob.SetRejectEmptyHardDelete(true)
		delBob.SetDeleteForSender(bob)
		delBob.SetNewerThan(now.Add(-120 * time.Second))
		if err := adp.MessageDeleteList(topicName, delBob); err != types.ErrPermissionDenied {
			t.Fatalf("bob legacy nested recall: got %v, want ErrPermissionDenied", err)
		}

		// 2. Owner Alice recalling fresh leaf l3Seq while canonical root rSeq is 180s old -> ErrDelAge (422), all 4 intact!
		delExpired := &types.DelMessage{
			ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			Topic:       topicName,
			DelId:       62002,
			Actor:       alice.String(),
			SeqIdRanges: []types.Range{{Low: l3Seq}},
		}
		delExpired.SetRejectEmptyHardDelete(true)
		delExpired.SetDeleteForSender(alice)
		delExpired.SetNewerThan(now.Add(-120 * time.Second))
		if err := adp.MessageDeleteList(topicName, delExpired); err != types.ErrDelAge {
			t.Fatalf("expired legacy nested recall: got %v, want ErrDelAge", err)
		}
		var liveBefore int
		if err := db.QueryRow(ctx,
			"SELECT COUNT(*) FROM messages WHERE topic=$1 AND seqid BETWEEN $2 AND $3 AND deletedat IS NULL",
			topicName, rSeq, l3Seq).Scan(&liveBefore); err != nil {
			t.Fatal(err)
		}
		if liveBefore != 4 {
			t.Fatalf("expected all 4 legacy rows intact after 422, got %d", liveBefore)
		}

		// 3. Move canonical root inside 120s window -> recalling leaf l3Seq deletes ALL 4 rows atomically!
		if _, err := db.Exec(ctx, "UPDATE messages SET createdat=$1 WHERE topic=$2 AND seqid=$3", now, topicName, rSeq); err != nil {
			t.Fatal(err)
		}
		delOK := &types.DelMessage{
			ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			Topic:       topicName,
			DelId:       62003,
			Actor:       alice.String(),
			SeqIdRanges: []types.Range{{Low: l3Seq}},
		}
		delOK.SetRejectEmptyHardDelete(true)
		delOK.SetDeleteForSender(alice)
		delOK.SetNewerThan(now.Add(-120 * time.Second))
		delOK.SetUpdateHighWaterMarks(true)
		if err := adp.MessageDeleteList(topicName, delOK); err != nil {
			t.Fatalf("legacy nested recall failed: %v", err)
		}
		if delOK.RootSeq != rSeq {
			t.Fatalf("got RootSeq=%d, want %d", delOK.RootSeq, rSeq)
		}
		var liveAfter int
		if err := db.QueryRow(ctx,
			"SELECT COUNT(*) FROM messages WHERE topic=$1 AND seqid BETWEEN $2 AND $3 AND deletedat IS NULL",
			topicName, rSeq, l3Seq).Scan(&liveAfter); err != nil {
			t.Fatal(err)
		}
		if liveAfter != 0 {
			t.Fatalf("expected 0 live rows after legacy nested recall, got %d", liveAfter)
		}
	})

	t.Run("legacy_cross_user_forged_child_isolation", func(t *testing.T) {
		now := time.Now().UTC()
		rSeq := 63000
		aEditSeq := 63001
		bobForgedSeq := 63002
		aliceInt := decodeUid(testData.Users[1].Id)
		bobInt := decodeUid(testData.Users[2].Id)

		if _, err := db.Exec(ctx,
			`INSERT INTO messages(createdat,updatedat,seqid,topic,"from",head,content) VALUES
			 ($1,$1,$2,$5,$6,'{}'::json,'"alice-root"'::json),
			 ($1,$1,$3,$5,$6,$8::json,'"alice-edit"'::json),
			 ($1,$1,$4,$5,$7,$8::json,'"bob-forged-child"'::json)`,
			now, rSeq, aEditSeq, bobForgedSeq, topicName, aliceInt, bobInt, fmt.Sprintf(`{"replace":":%d"}`, rSeq)); err != nil {
			t.Fatal(err)
		}

		// Bob recalling his forged child -> 403 (root belongs to Alice).
		delBob := &types.DelMessage{
			ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			Topic:       topicName,
			DelId:       63001,
			Actor:       bob.String(),
			SeqIdRanges: []types.Range{{Low: bobForgedSeq}},
		}
		delBob.SetRejectEmptyHardDelete(true)
		delBob.SetDeleteForSender(bob)
		if err := adp.MessageDeleteList(topicName, delBob); err != types.ErrPermissionDenied {
			t.Fatalf("bob recalling forged child: got %v, want ErrPermissionDenied", err)
		}

		// Alice explicitly targeting Bob's row -> 403.
		delAliceOnBob := &types.DelMessage{
			ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			Topic:       topicName,
			DelId:       63002,
			Actor:       alice.String(),
			SeqIdRanges: []types.Range{{Low: bobForgedSeq}},
		}
		delAliceOnBob.SetRejectEmptyHardDelete(true)
		delAliceOnBob.SetDeleteForSender(alice)
		if err := adp.MessageDeleteList(topicName, delAliceOnBob); err != types.ErrPermissionDenied {
			t.Fatalf("alice targeting bob row: got %v, want ErrPermissionDenied", err)
		}

		// Alice recalling her own root -> deletes {rSeq, aEditSeq}, preserves Bob's row!
		delAlice := &types.DelMessage{
			ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			Topic:       topicName,
			DelId:       63003,
			Actor:       alice.String(),
			SeqIdRanges: []types.Range{{Low: rSeq}},
		}
		delAlice.SetRejectEmptyHardDelete(true)
		delAlice.SetDeleteForSender(alice)
		if err := adp.MessageDeleteList(topicName, delAlice); err != nil {
			t.Fatalf("alice recalling own root: %v", err)
		}
		var aliceLive, bobLive int
		_ = db.QueryRow(ctx, "SELECT COUNT(*) FROM messages WHERE topic=$1 AND seqid IN ($2,$3) AND deletedat IS NULL",
			topicName, rSeq, aEditSeq).Scan(&aliceLive)
		_ = db.QueryRow(ctx, "SELECT COUNT(*) FROM messages WHERE topic=$1 AND seqid=$2 AND deletedat IS NULL",
			topicName, bobForgedSeq).Scan(&bobLive)
		if aliceLive != 0 || bobLive != 1 {
			t.Fatalf("expected aliceLive=0 bobLive=1, got %d/%d", aliceLive, bobLive)
		}
	})

	t.Run("concurrent_50_round_nested_noncanonical_edit_vs_recall", func(t *testing.T) {
		baseSeq := 64000
		baseDelID := 64000
		const rounds = 50
		for r := 0; r < rounds; r++ {
			rootSeq := baseSeq + r*10
			edit1Seq := rootSeq + 1
			nestedSeq := rootSeq + 2
			delID := baseDelID + r
			now := time.Now().UTC()

			rootMsg := &types.Message{
				ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
				SeqId:     rootSeq,
				Topic:     topicName,
				From:      alice.String(),
				Content:   "root",
			}
			if err := adp.MessageSave(rootMsg); err != nil {
				t.Fatalf("round %d save root: %v", r, err)
			}
			edit1 := &types.Message{
				ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
				SeqId:     edit1Seq,
				Topic:     topicName,
				From:      alice.String(),
				Head:      types.KVMap{"replace": fmt.Sprintf(":0%d", rootSeq)},
				Content:   "edit1",
			}
			edit1.SetRejectReplaceOfDeleted(true)
			if err := adp.MessageSave(edit1); err != nil {
				t.Fatalf("round %d save edit1: %v", r, err)
			}

			// Race a nested non-canonical edit targeting edit1 against recalling edit1!
			nestedEdit := &types.Message{
				ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
				SeqId:     nestedSeq,
				Topic:     topicName,
				From:      alice.String(),
				Head:      types.KVMap{"replace": fmt.Sprintf(":+0%d", edit1Seq)},
				Content:   "nested-edit",
			}
			nestedEdit.SetRejectReplaceOfDeleted(true)

			toDel := &types.DelMessage{
				ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
				Topic:       topicName,
				DelId:       delID,
				Actor:       alice.String(),
				SeqIdRanges: []types.Range{{Low: edit1Seq}},
			}
			toDel.SetRejectEmptyHardDelete(true)
			toDel.SetDeleteForSender(alice)
			toDel.SetNewerThan(now.Add(-120 * time.Second))
			toDel.SetUpdateHighWaterMarks(true)

			start := make(chan struct{})
			var wg sync.WaitGroup
			var editErr, delErr error
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				editErr = adp.MessageSave(nestedEdit)
			}()
			go func() {
				defer wg.Done()
				<-start
				delErr = adp.MessageDeleteList(topicName, toDel)
			}()
			close(start)
			wg.Wait()

			if delErr != nil {
				t.Fatalf("round %d: recall err (deadlock?): %v", r, delErr)
			}
			if editErr != nil && editErr != types.ErrTargetDeleted {
				t.Fatalf("round %d: unexpected nested edit err: %v", r, editErr)
			}
			var liveCount int
			if err := db.QueryRow(ctx,
				"SELECT COUNT(*) FROM messages WHERE topic=$1 AND seqid IN ($2,$3,$4) AND deletedat IS NULL",
				topicName, rootSeq, edit1Seq, nestedSeq).Scan(&liveCount); err != nil {
				t.Fatal(err)
			}
			if liveCount != 0 {
				t.Fatalf("round %d: nested edit resurrection! liveCount=%d editErr=%v", r, liveCount, editErr)
			}
		}
	})
}

// TestP002TransactionalDeletionAndSaveFailureInjection injects real PostgreSQL BEFORE UPDATE
// trigger failures on topics and subscriptions mid-transaction to prove full atomic rollback
// and clean post-recovery retry + synchronization for both deletion and message save.
func TestP002TransactionalDeletionAndSaveFailureInjection(t *testing.T) {
	topicName := testData.Topics[1].Id
	alice := types.ParseUid(testData.Users[1].Id)
	if alice.IsZero() {
		t.Fatal("failed to parse test user uid")
	}

	installFailTrigger := func(table, trigName, fnName, matchCol, errMsg string) func() {
		sql := fmt.Sprintf(`
			CREATE OR REPLACE FUNCTION %s() RETURNS trigger AS $$
			BEGIN
				IF NEW.%s = '%s' THEN
					RAISE EXCEPTION '%s';
				END IF;
				RETURN NEW;
			END;
			$$ LANGUAGE plpgsql;
			DROP TRIGGER IF EXISTS %s ON %s;
			CREATE TRIGGER %s BEFORE UPDATE ON %s FOR EACH ROW EXECUTE FUNCTION %s();
		`, fnName, matchCol, topicName, errMsg, trigName, table, trigName, table, fnName)
		if _, err := db.Exec(ctx, sql); err != nil {
			t.Fatalf("install trigger %s on %s: %v", trigName, table, err)
		}
		return func() {
			_, _ = db.Exec(ctx, fmt.Sprintf("DROP TRIGGER IF EXISTS %s ON %s; DROP FUNCTION IF EXISTS %s();", trigName, table, fnName))
		}
	}

	t.Run("hard_delete_rolls_back_on_topics_update_failure_then_recovers", func(t *testing.T) {
		now := time.Now().UTC()
		seq := 71001
		delID := 71001

		msg := &types.Message{
			ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			SeqId:     seq,
			Topic:     topicName,
			From:      alice.String(),
			Content:   "p002-topics-fail",
		}
		if err := adp.MessageSave(msg); err != nil {
			t.Fatal(err)
		}
		var origTopicDelID, origSubDelID int
		_ = db.QueryRow(ctx, "SELECT delid FROM topics WHERE name=$1", topicName).Scan(&origTopicDelID)
		_ = db.QueryRow(ctx, "SELECT MAX(delid) FROM subscriptions WHERE topic=$1", topicName).Scan(&origSubDelID)

		cleanup := installFailTrigger("topics", "trg_p002_fail_topics_del", "fn_p002_fail_topics_del", "name", "injected_topics_del_fail")
		defer cleanup()

		toDel := &types.DelMessage{
			ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			Topic:       topicName,
			DelId:       delID,
			Actor:       alice.String(),
			SeqIdRanges: []types.Range{{Low: seq}},
		}
		toDel.SetRejectEmptyHardDelete(true)
		toDel.SetDeleteForSender(alice)
		toDel.SetNewerThan(now.Add(-120 * time.Second))
		toDel.SetUpdateHighWaterMarks(true)

		err := adp.MessageDeleteList(topicName, toDel)
		if err == nil {
			t.Fatal("expected error from injected topics UPDATE failure")
		}
		if toDel.GetHighWaterUpdated() {
			t.Fatal("HighWaterUpdated must remain false on rolled-back tx")
		}

		// Verify 100% rollback: message alive, dellog absent, topics/subs delid untouched.
		var msgAlive bool
		var dlCount, gotTopicDelID, gotSubDelID int
		_ = db.QueryRow(ctx, "SELECT deletedat IS NULL AND delid=0 FROM messages WHERE topic=$1 AND seqid=$2", topicName, seq).Scan(&msgAlive)
		_ = db.QueryRow(ctx, "SELECT COUNT(*) FROM dellog WHERE topic=$1 AND delid=$2", topicName, delID).Scan(&dlCount)
		_ = db.QueryRow(ctx, "SELECT delid FROM topics WHERE name=$1", topicName).Scan(&gotTopicDelID)
		_ = db.QueryRow(ctx, "SELECT MAX(delid) FROM subscriptions WHERE topic=$1", topicName).Scan(&gotSubDelID)
		if !msgAlive || dlCount != 0 || gotTopicDelID != origTopicDelID || gotSubDelID != origSubDelID {
			t.Fatalf("partial commit leaked! msgAlive=%v dlCount=%d topicDel=%d/%d subDel=%d/%d",
				msgAlive, dlCount, gotTopicDelID, origTopicDelID, gotSubDelID, origSubDelID)
		}

		// Remove fault -> retry exact same delID succeeds and MessageGetDeleted syncs cleanly!
		cleanup()
		retryDel := &types.DelMessage{
			ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			Topic:       topicName,
			DelId:       delID,
			Actor:       alice.String(),
			SeqIdRanges: []types.Range{{Low: seq}},
		}
		retryDel.SetRejectEmptyHardDelete(true)
		retryDel.SetDeleteForSender(alice)
		retryDel.SetNewerThan(now.Add(-120 * time.Second))
		retryDel.SetUpdateHighWaterMarks(true)

		if err := adp.MessageDeleteList(topicName, retryDel); err != nil {
			t.Fatalf("retry after recovery failed: %v", err)
		}
		if !retryDel.GetHighWaterUpdated() {
			t.Fatal("HighWaterUpdated must be true after atomic commit")
		}
		_ = db.QueryRow(ctx, "SELECT delid FROM topics WHERE name=$1", topicName).Scan(&gotTopicDelID)
		_ = db.QueryRow(ctx, "SELECT MIN(delid) FROM subscriptions WHERE topic=$1", topicName).Scan(&gotSubDelID)
		if gotTopicDelID != delID || gotSubDelID != delID {
			t.Fatalf("expected topics/subs delid=%d, got %d/%d", delID, gotTopicDelID, gotSubDelID)
		}
		gotEntries, err := adp.MessageGetDeleted(topicName, alice, &types.QueryOpt{Since: delID, Before: delID + 1, Limit: 10, GroupByDelId: true})
		if err != nil || len(gotEntries) != 1 || gotEntries[0].DelId != delID || gotEntries[0].RootSeq != seq {
			t.Fatalf("post-recovery MessageGetDeleted mismatch: entries=%+v err=%v", gotEntries, err)
		}
	})

	t.Run("hard_delete_rolls_back_all_four_tables_on_subscriptions_update_failure", func(t *testing.T) {
		now := time.Now().UTC()
		seq := 72001
		delID := 72001

		msg := &types.Message{
			ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			SeqId:     seq,
			Topic:     topicName,
			From:      alice.String(),
			Content:   "p002-subs-fail",
		}
		if err := adp.MessageSave(msg); err != nil {
			t.Fatal(err)
		}
		var origTopicDelID int
		_ = db.QueryRow(ctx, "SELECT delid FROM topics WHERE name=$1", topicName).Scan(&origTopicDelID)

		// UPDATE topics succeeds in-tx, THEN UPDATE subscriptions fails -> ALL FOUR must roll back!
		cleanup := installFailTrigger("subscriptions", "trg_p002_fail_subs_del", "fn_p002_fail_subs_del", "topic", "injected_subs_del_fail")
		defer cleanup()

		toDel := &types.DelMessage{
			ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			Topic:       topicName,
			DelId:       delID,
			Actor:       alice.String(),
			SeqIdRanges: []types.Range{{Low: seq}},
		}
		toDel.SetRejectEmptyHardDelete(true)
		toDel.SetDeleteForSender(alice)
		toDel.SetNewerThan(now.Add(-120 * time.Second))
		toDel.SetUpdateHighWaterMarks(true)

		if err := adp.MessageDeleteList(topicName, toDel); err == nil {
			t.Fatal("expected error from injected subscriptions UPDATE failure")
		}
		var msgAlive bool
		var dlCount, gotTopicDelID int
		_ = db.QueryRow(ctx, "SELECT deletedat IS NULL AND delid=0 FROM messages WHERE topic=$1 AND seqid=$2", topicName, seq).Scan(&msgAlive)
		_ = db.QueryRow(ctx, "SELECT COUNT(*) FROM dellog WHERE topic=$1 AND delid=$2", topicName, delID).Scan(&dlCount)
		_ = db.QueryRow(ctx, "SELECT delid FROM topics WHERE name=$1", topicName).Scan(&gotTopicDelID)
		if !msgAlive || dlCount != 0 || gotTopicDelID != origTopicDelID {
			t.Fatalf("subscriptions failure leaked partial state! msgAlive=%v dlCount=%d topicDel=%d/%d",
				msgAlive, dlCount, gotTopicDelID, origTopicDelID)
		}

		// Recover and verify retry + sync.
		cleanup()
		if err := adp.MessageDeleteList(topicName, toDel); err != nil {
			t.Fatalf("retry after subs recovery failed: %v", err)
		}
		gotEntries, err := adp.MessageGetDeleted(topicName, alice, &types.QueryOpt{Since: delID, Before: delID + 1, Limit: 10, GroupByDelId: true})
		if err != nil || len(gotEntries) != 1 || gotEntries[0].DelId != delID {
			t.Fatalf("post-recovery sync failed: entries=%+v err=%v", gotEntries, err)
		}
	})

	t.Run("soft_delete_rolls_back_on_subscriptions_update_failure", func(t *testing.T) {
		now := time.Now().UTC()
		delID := 73001
		var origTopicDelID int
		_ = db.QueryRow(ctx, "SELECT delid FROM topics WHERE name=$1", topicName).Scan(&origTopicDelID)

		cleanup := installFailTrigger("subscriptions", "trg_p002_fail_subs_soft", "fn_p002_fail_subs_soft", "topic", "injected_subs_soft_fail")
		defer cleanup()

		toDel := &types.DelMessage{
			ObjHeader:   types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			Topic:       topicName,
			DeletedFor:  alice.String(),
			DelId:       delID,
			SeqIdRanges: []types.Range{{Low: 1}},
		}
		toDel.SetUpdateHighWaterMarks(true)

		if err := adp.MessageDeleteList(topicName, toDel); err == nil {
			t.Fatal("expected error from injected subscriptions UPDATE failure on soft delete")
		}
		var dlCount, gotTopicDelID int
		_ = db.QueryRow(ctx, "SELECT COUNT(*) FROM dellog WHERE topic=$1 AND delid=$2", topicName, delID).Scan(&dlCount)
		_ = db.QueryRow(ctx, "SELECT delid FROM topics WHERE name=$1", topicName).Scan(&gotTopicDelID)
		if dlCount != 0 || gotTopicDelID != origTopicDelID {
			t.Fatalf("soft delete leaked partial state! dlCount=%d topicDel=%d/%d", dlCount, gotTopicDelID, origTopicDelID)
		}
	})

	t.Run("message_save_rolls_back_on_topics_seqid_failure_and_recovers", func(t *testing.T) {
		now := time.Now().UTC()
		rootSeq := 74001
		editSeq := 74002

		// Save root cleanly first.
		root := &types.Message{
			ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			SeqId:     rootSeq,
			Topic:     topicName,
			From:      alice.String(),
			Content:   "p002-save-root",
		}
		root.SetAtomicTopicUpdate(true)
		if err := adp.MessageSave(root); err != nil {
			t.Fatalf("save root: %v", err)
		}
		if !root.GetTopicUpdated() {
			t.Fatal("expected TopicUpdated=true after atomic MessageSave")
		}

		// Inject topics UPDATE failure for both plain message and replace edit.
		cleanup := installFailTrigger("topics", "trg_p002_fail_topics_save", "fn_p002_fail_topics_save", "name", "injected_topics_save_fail")
		defer cleanup()

		for _, tc := range []struct {
			name string
			seq  int
			head types.KVMap
		}{
			{"plain", 74003, nil},
			{"replace_edit", editSeq, types.KVMap{"replace": fmt.Sprintf(":%d", rootSeq)}},
		} {
			m := &types.Message{
				ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
				SeqId:     tc.seq,
				Topic:     topicName,
				From:      alice.String(),
				Head:      tc.head,
				Content:   "should-rollback",
			}
			m.SetRejectReplaceOfDeleted(true)
			m.SetAtomicTopicUpdate(true)
			if err := adp.MessageSave(m); err == nil {
				t.Fatalf("%s: expected error from injected topics UPDATE failure", tc.name)
			}
			if m.GetTopicUpdated() {
				t.Fatalf("%s: TopicUpdated must remain false on rollback", tc.name)
			}
			var count int
			_ = db.QueryRow(ctx, "SELECT COUNT(*) FROM messages WHERE topic=$1 AND seqid=$2", topicName, tc.seq).Scan(&count)
			if count != 0 {
				t.Fatalf("%s: orphaned message row survived topics UPDATE rollback! count=%d", tc.name, count)
			}
		}

		// Remove fault -> retry exact same seqIDs succeeds (no messages_topic_seqid wedge!).
		cleanup()
		retryEdit := &types.Message{
			ObjHeader: types.ObjHeader{CreatedAt: now, UpdatedAt: now},
			SeqId:     editSeq,
			Topic:     topicName,
			From:      alice.String(),
			Head:      types.KVMap{"replace": fmt.Sprintf(":%d", rootSeq)},
			Content:   "recovered-edit",
		}
		retryEdit.SetRejectReplaceOfDeleted(true)
		retryEdit.SetAtomicTopicUpdate(true)
		if err := adp.MessageSave(retryEdit); err != nil {
			t.Fatalf("retry edit after recovery failed: %v", err)
		}
		var gotSeqID int
		_ = db.QueryRow(ctx, "SELECT seqid FROM topics WHERE name=$1", topicName).Scan(&gotSeqID)
		if gotSeqID != editSeq || !retryEdit.GetTopicUpdated() {
			t.Fatalf("expected topics.seqid=%d & TopicUpdated=true, got %d/%v", editSeq, gotSeqID, retryEdit.GetTopicUpdated())
		}
	})
}
