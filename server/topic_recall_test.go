package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/tinode/chat/server/store/types"
)

func TestReplyDelMsgHardDeleteDisabledCircuitBreaker(t *testing.T) {
	defer func(prevDisabled, prevStrict bool) {
		globals.hardDeleteDisabled = prevDisabled
		globals.rejectEmptyHardDelete = prevStrict
	}(globals.hardDeleteDisabled, globals.rejectEmptyHardDelete)

	globals.hardDeleteDisabled = true
	globals.rejectEmptyHardDelete = false

	// Both a deleter (ModeCP2PD) and a non-deleter (ModeCP2P) must get 503 BEFORE IsDeleter()
	// check, with zero DB writes, zero soft-delete downgrade, and zero broadcasts.
	for _, tc := range []struct {
		name string
		mode types.AccessMode
	}{
		{"deleter", types.ModeCP2PD},
		{"non_deleter", types.ModeCP2P},
	} {
		t.Run(tc.name, func(t *testing.T) {
			topicName := "p2pBreaker"
			helper := TopicTestHelper{}
			setUpDelTopic(t, &helper, topicName, tc.mode)
			defer helper.tearDown()

			// No DeleteList or DeleteListDetailed calls expected.
			err := helper.topic.replyDelMsg(helper.sessions[0], helper.uids[0], false, delMsgRequest(&helper, true))
			if err != types.ErrHardDeleteDisabled {
				t.Fatalf("got err %v, want ErrHardDeleteDisabled", err)
			}
			helper.finish()

			if helper.topic.delID != 0 {
				t.Fatalf("delID advanced to %d on 503", helper.topic.delID)
			}
			if len(helper.hubMessages) != 0 {
				t.Fatalf("unexpected hub broadcasts on 503: %d", len(helper.hubMessages))
			}
			if len(helper.results[0].messages) != 1 {
				t.Fatalf("expected 1 ctrl message, got %d", len(helper.results[0].messages))
			}
			ctrl := helper.results[0].messages[0].(*ServerComMessage).Ctrl
			if ctrl == nil || ctrl.Code != http.StatusServiceUnavailable {
				t.Fatalf("expected 503 ctrl, got %+v", ctrl)
			}
			params, _ := ctrl.Params.(map[string]any)
			if params["what"] != "hard_delete_disabled" {
				t.Fatalf("expected what=hard_delete_disabled, got %+v", params)
			}
		})
	}
}

func TestReplyDelMsgStrictRejectsNonDeleterNoDowngrade(t *testing.T) {
	defer func(prevStrict bool) { globals.rejectEmptyHardDelete = prevStrict }(globals.rejectEmptyHardDelete)
	globals.rejectEmptyHardDelete = true

	topicName := "p2pNoDowngrade"
	helper := TopicTestHelper{}
	setUpDelTopic(t, &helper, topicName, types.ModeCP2P) // JRWPA: no 'D'
	defer helper.tearDown()

	err := helper.topic.replyDelMsg(helper.sessions[0], helper.uids[0], false, delMsgRequest(&helper, true))
	if err != types.ErrPermissionDenied {
		t.Fatalf("got err %v, want ErrPermissionDenied", err)
	}
	helper.finish()

	if helper.topic.delID != 0 {
		t.Fatalf("delID must not increment on 403, got %d", helper.topic.delID)
	}
	ctrl := helper.results[0].messages[0].(*ServerComMessage).Ctrl
	if ctrl == nil || ctrl.Code != http.StatusForbidden {
		t.Fatalf("expected 403 ctrl, got %+v", ctrl)
	}
	params, _ := ctrl.Params.(map[string]any)
	if params["what"] != "del_perm" {
		t.Fatalf("expected what=del_perm, got %+v", params)
	}
}

func TestReplyDelMsgStrictErrorMappingsAnd304(t *testing.T) {
	defer func(prevStrict, prevOwn bool, prevHeader string) {
		globals.rejectEmptyHardDelete = prevStrict
		globals.hardDeleteOwnOnly = prevOwn
		globals.dellogRefHeader = prevHeader
	}(globals.rejectEmptyHardDelete, globals.hardDeleteOwnOnly, globals.dellogRefHeader)

	globals.rejectEmptyHardDelete = true
	globals.hardDeleteOwnOnly = true
	globals.dellogRefHeader = "x-att-ref"

	t.Run("del_age_422", func(t *testing.T) {
		helper := TopicTestHelper{}
		setUpDelTopic(t, &helper, "p2pAge", types.ModeCP2PD)
		defer helper.tearDown()
		user1 := helper.uids[0]

		helper.mm.EXPECT().DeleteListDetailed("p2pAge", 1, types.ZeroUid, gomock.Any(), user1, user1,
			[]types.Range{{Low: 7, Hi: 9}}, gomock.Any()).Return(nil, types.ErrDelAge)

		err := helper.topic.replyDelMsg(helper.sessions[0], user1, false, delMsgRequest(&helper, true))
		if err != types.ErrDelAge {
			t.Fatalf("got %v, want ErrDelAge", err)
		}
		helper.finish()
		if helper.topic.delID != 0 || len(helper.hubMessages) != 0 {
			t.Fatalf("expected no delID increment or broadcast on 422")
		}
		ctrl := helper.results[0].messages[0].(*ServerComMessage).Ctrl
		if ctrl.Code != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422, got %d", ctrl.Code)
		}
		if ctrl.Params.(map[string]any)["what"] != "del_age" {
			t.Fatalf("expected what=del_age, got %+v", ctrl.Params)
		}
	})

	t.Run("multi_root_400", func(t *testing.T) {
		helper := TopicTestHelper{}
		setUpDelTopic(t, &helper, "p2pMulti", types.ModeCP2PD)
		defer helper.tearDown()
		user1 := helper.uids[0]

		helper.mm.EXPECT().DeleteListDetailed("p2pMulti", 1, types.ZeroUid, gomock.Any(), user1, user1,
			[]types.Range{{Low: 7, Hi: 9}}, gomock.Any()).Return(nil, types.ErrMultiRootRecall)

		err := helper.topic.replyDelMsg(helper.sessions[0], user1, false, delMsgRequest(&helper, true))
		if err != types.ErrMultiRootRecall {
			t.Fatalf("got %v, want ErrMultiRootRecall", err)
		}
		helper.finish()
		ctrl := helper.results[0].messages[0].(*ServerComMessage).Ctrl
		if ctrl.Code != http.StatusBadRequest || ctrl.Params.(map[string]any)["what"] != "multi_root_recall" {
			t.Fatalf("expected 400 multi_root_recall, got %+v", ctrl)
		}
	})

	t.Run("not_found_404_above_last_id", func(t *testing.T) {
		helper := TopicTestHelper{}
		setUpDelTopic(t, &helper, "p2pNF", types.ModeCP2PD)
		defer helper.tearDown()
		req := delMsgRequest(&helper, true)
		req.Del.DelSeq = []MsgRange{{LowId: 99}}

		err := helper.topic.replyDelMsg(helper.sessions[0], helper.uids[0], false, req)
		if err != types.ErrNotFound {
			t.Fatalf("got %v, want ErrNotFound", err)
		}
		helper.finish()
		ctrl := helper.results[0].messages[0].(*ServerComMessage).Ctrl
		if ctrl.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", ctrl.Code)
		}
	})

	t.Run("idempotent_304_with_authoritative_metadata", func(t *testing.T) {
		helper := TopicTestHelper{}
		setUpDelTopic(t, &helper, "p2p304", types.ModeCP2PD)
		helper.topic.delID = 4
		defer helper.tearDown()
		user1 := helper.uids[0]

		helper.mm.EXPECT().DeleteListDetailed("p2p304", 5, types.ZeroUid, gomock.Any(), user1, user1,
			[]types.Range{{Low: 7, Hi: 9}}, gomock.Any()).Return(&types.DeleteListResult{
			DelId:   4,
			Ranges:  []types.Range{{Low: 7, Hi: 9}},
			RootSeq: 7,
			Actor:   user1.String(),
		}, types.ErrNotModified)

		err := helper.topic.replyDelMsg(helper.sessions[0], user1, false, delMsgRequest(&helper, true))
		if err != types.ErrNotModified {
			t.Fatalf("got %v, want ErrNotModified", err)
		}
		helper.finish()
		if helper.topic.delID != 4 {
			t.Fatalf("delID must not advance on 304, got %d", helper.topic.delID)
		}
		if len(helper.hubMessages) != 0 {
			t.Fatalf("expected 0 broadcasts on 304, got %d", len(helper.hubMessages))
		}
		ctrl := helper.results[0].messages[0].(*ServerComMessage).Ctrl
		if ctrl.Code != http.StatusNotModified {
			t.Fatalf("expected 304, got %d", ctrl.Code)
		}
		params := ctrl.Params.(map[string]any)
		if params["del"] != 4 || params["root_seq"] != 7 || params["actor"] != user1.UserId() {
			t.Fatalf("unexpected 304 params: %+v", params)
		}
	})

	t.Run("success_200_with_hard_pres_and_ctrl_metadata", func(t *testing.T) {
		helper := TopicTestHelper{}
		setUpDelTopic(t, &helper, "p2pOK", types.ModeCP2PD)
		defer helper.tearDown()
		user1 := helper.uids[0]

		helper.mm.EXPECT().DeleteListDetailed("p2pOK", 1, types.ZeroUid, gomock.Any(), user1, user1,
			[]types.Range{{Low: 7, Hi: 9}}, gomock.Any()).Return(&types.DeleteListResult{
			DelId:   1,
			Ranges:  []types.Range{{Low: 6, Hi: 9}},
			RootSeq: 6,
			Actor:   user1.String(),
		}, nil)

		err := helper.topic.replyDelMsg(helper.sessions[0], user1, false, delMsgRequest(&helper, true))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		helper.finish()
		if helper.topic.delID != 1 {
			t.Fatalf("expected delID=1, got %d", helper.topic.delID)
		}
		ctrl := helper.results[0].messages[0].(*ServerComMessage).Ctrl
		params := ctrl.Params.(map[string]any)
		if ctrl.Code != http.StatusOK || params["del"] != 1 || params["root_seq"] != 6 || params["actor"] != user1.UserId() {
			t.Fatalf("unexpected 200 params: %+v", params)
		}
		// Verify online pres carries hard: true and root_seq: 6
		topicMsgs := helper.hubMessages["p2pOK"]
		if len(topicMsgs) != 1 || topicMsgs[0].Pres == nil || !topicMsgs[0].Pres.Hard || topicMsgs[0].Pres.RootSeq != 6 {
			t.Fatalf("expected hard=true root_seq=6 in online pres, got %+v", topicMsgs)
		}
	})
}

func TestSaveAndBroadcastMessageConflictMappings(t *testing.T) {
	defer func(prevRep, prevUniq bool, prevHeader string) {
		globals.rejectReplaceOfDeleted = prevRep
		globals.uniqueRefHeader = prevUniq
		globals.dellogRefHeader = prevHeader
	}(globals.rejectReplaceOfDeleted, globals.uniqueRefHeader, globals.dellogRefHeader)

	globals.rejectReplaceOfDeleted = true
	globals.uniqueRefHeader = true
	globals.dellogRefHeader = "x-att-ref"

	for _, tc := range []struct {
		name     string
		storeErr error
		wantCode int
		wantWhat string
	}{
		{"target_deleted", types.ErrTargetDeleted, http.StatusConflict, "target_deleted"},
		{"duplicate_ref", types.ErrDuplicateRef, http.StatusConflict, "duplicate_ref"},
		{"malformed_replace", types.ErrMalformed, http.StatusBadRequest, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			helper := TopicTestHelper{}
			setUpDelTopic(t, &helper, "p2pPub", types.ModeCP2PD)
			defer helper.tearDown()

			helper.mm.EXPECT().Save(gomock.Any(), gomock.Any(), gomock.Any()).Return(tc.storeErr, false)
			req := &ClientComMessage{
				Id:        "pub1",
				Original:  helper.uids[1].UserId(),
				AsUser:    helper.uids[0].UserId(),
				Timestamp: time.Now().UTC(),
				sess:      helper.sessions[0],
			}
			err := helper.topic.saveAndBroadcastMessage(req, helper.uids[0], false, nil, map[string]any{"replace": ":1"}, "hi")
			if err != tc.storeErr {
				t.Fatalf("got err %v, want %v", err, tc.storeErr)
			}
			helper.finish()
			ctrl := helper.results[0].messages[0].(*ServerComMessage).Ctrl
			if ctrl.Code != tc.wantCode {
				t.Fatalf("got code %d, want %d", ctrl.Code, tc.wantCode)
			}
			if tc.wantWhat != "" && ctrl.Params.(map[string]any)["what"] != tc.wantWhat {
				t.Fatalf("got what=%v, want %s", ctrl.Params, tc.wantWhat)
			}
		})
	}
}

func TestReplyGetDelStrictSnapshotAndEntries(t *testing.T) {
	defer func(prev bool) { globals.rejectEmptyHardDelete = prev }(globals.rejectEmptyHardDelete)
	globals.rejectEmptyHardDelete = true

	helper := TopicTestHelper{}
	setUpDelTopic(t, &helper, "p2pGetDel", types.ModeCP2PD)
	helper.topic.delID = 12
	defer helper.tearDown()

	user1 := helper.uids[0]
	entries := []types.DelMessage{
		{DelId: 1, Actor: user1.String(), RootSeq: 10, SeqIdRanges: []types.Range{{Low: 10}}},
		{DelId: 2, DeletedFor: user1.String(), SeqIdRanges: []types.Range{{Low: 11}}},
	}
	helper.mm.EXPECT().GetDeletedEntries("p2pGetDel", user1, gomock.Any()).DoAndReturn(
		func(topic string, forUser types.Uid, opt *types.QueryOpt) ([]types.DelMessage, []types.Range, int, bool, error) {
			if !opt.GroupByDelId || opt.Before != 13 {
				t.Fatalf("unexpected query opt: %+v", opt)
			}
			return entries, []types.Range{{Low: 10, Hi: 12}}, 2, false, nil
		})

	msg := &ClientComMessage{Id: "g1", Timestamp: time.Now().UTC(), sess: helper.sessions[0]}
	if err := helper.topic.replyGetDel(helper.sessions[0], user1, &MsgGetOpts{SinceId: 1, Limit: 5}, msg); err != nil {
		t.Fatalf("replyGetDel failed: %v", err)
	}
	helper.finish()

	meta := helper.results[0].messages[0].(*ServerComMessage).Meta
	if meta == nil || meta.Del == nil {
		t.Fatalf("expected meta del")
	}
	if meta.Del.ServerDel != 12 || meta.Del.HasMore == nil || *meta.Del.HasMore {
		t.Fatalf("unexpected pagination meta: %+v", meta.Del)
	}
	if len(meta.Del.Entries) != 2 || !meta.Del.Entries[0].Hard || meta.Del.Entries[1].Hard {
		t.Fatalf("unexpected entries: %+v", meta.Del.Entries)
	}
}

func TestReplyDelMsgStrictSoftDeleteUsesDeleteListDetailed(t *testing.T) {
	defer func(prev bool) { globals.rejectEmptyHardDelete = prev }(globals.rejectEmptyHardDelete)
	globals.rejectEmptyHardDelete = true

	helper := TopicTestHelper{}
	setUpDelTopic(t, &helper, "p2pSoftStrict", types.ModeCP2PD)
	defer helper.tearDown()
	user1 := helper.uids[0]

	helper.mm.EXPECT().DeleteListDetailed("p2pSoftStrict", 1, user1, time.Duration(0), types.ZeroUid, user1,
		[]types.Range{{Low: 7, Hi: 9}}, gomock.Any()).Return(&types.DeleteListResult{DelId: 1}, nil)

	if err := helper.topic.replyDelMsg(helper.sessions[0], user1, false, delMsgRequest(&helper, false)); err != nil {
		t.Fatalf("strict soft delete failed: %v", err)
	}
	helper.finish()
	if helper.topic.delID != 1 {
		t.Fatalf("expected delID=1, got %d", helper.topic.delID)
	}
	registerSessionVerifyOutputs(t, helper.results[0], []int{http.StatusOK})
}
