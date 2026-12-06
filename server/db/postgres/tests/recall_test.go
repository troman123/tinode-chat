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
