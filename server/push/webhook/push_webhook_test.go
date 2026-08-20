package webhook

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/tinode/chat/server/push"
	types "github.com/tinode/chat/server/store/types"
)

func TestDisabledByDefaultNeedsNoSecrets(tt *testing.T) {
	h := &webhookPush{}
	ok, err := h.Init(json.RawMessage(`{"enabled":false}`))
	if err != nil || ok || h.IsReady() {
		tt.Fatalf("disabled adapter must remain inactive: ok=%v ready=%v err=%v", ok, h.IsReady(), err)
	}
}

func TestEnvelopeContainsHintsAndOpaqueDeviceIDsButNoContent(tt *testing.T) {
	uid := types.Uid(12345)
	receipt := &push.Receipt{
		To: map[types.Uid]push.Recipient{uid: {Delivered: 1, Devices: []string{"online-binding"}, Unread: 3}},
		Payload: push.Payload{
			What: push.ActMsg, Topic: "grp-test", Timestamp: time.Unix(1, 0).UTC(),
			From: "usrSender", SeqId: 42, Content: "private message body",
		},
	}
	got := buildEnvelope(receipt, map[types.Uid][]types.DeviceDef{uid: {
		{DeviceId: "online-binding", Platform: "ios"},
		{DeviceId: "11111111-1111-4111-8111-111111111111", Platform: "ios"},
	}})
	raw, err := json.Marshal(got)
	if err != nil {
		tt.Fatal(err)
	}
	text := string(raw)
	if json.Valid(raw) == false || len(got.Recipients) != 1 || len(got.Recipients[0].Devices) != 1 {
		tt.Fatalf("unexpected envelope %s", text)
	}
	for _, forbidden := range []string{"private message body", `"content"`, `"rc"`} {
		if contains(text, forbidden) {
			tt.Fatalf("webhook envelope leaked %q: %s", forbidden, text)
		}
	}
	if got.Payload.Seq != 42 || got.Payload.What != push.ActMsg {
		tt.Fatalf("sync hint lost: %+v", got.Payload)
	}
}

func contains(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
