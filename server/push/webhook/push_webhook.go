// Package webhook implements a generic, opt-in push receipt adapter.
//
// It resolves the opaque device IDs already registered with Tinode and posts a
// content-free receipt to an HTTP endpoint. The adapter has no application
// vocabulary: the downstream service decides how a device ID maps to a token
// and how the final notification is delivered.
package webhook

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/tinode/chat/server/logs"
	"github.com/tinode/chat/server/push"
	"github.com/tinode/chat/server/store"
	t "github.com/tinode/chat/server/store/types"
)

const (
	defaultBuffer    = 64
	defaultTimeoutMS = 5000
	maxTokenLifetime = 60
)

var handler webhookPush

type configType struct {
	Enabled     bool   `json:"enabled"`
	Endpoint    string `json:"endpoint"`
	Buffer      int    `json:"buffer"`
	TimeoutMS   int    `json:"timeout_ms"`
	KeyFile     string `json:"private_key_file"`
	KID         string `json:"kid"`
	Issuer      string `json:"issuer"`
	Audience    string `json:"audience"`
	LifetimeSec int    `json:"lifetime_sec"`
}

type webhookPush struct {
	initialized bool
	input       chan *push.Receipt
	channel     chan *push.ChannelReq
	stop        chan struct{}
	endpoint    *url.URL
	client      *http.Client
	signer      *ecdsa.PrivateKey
	config      configType
}

type recipient struct {
	User      string   `json:"user"`
	Devices   []string `json:"devices"`
	Topic     string   `json:"topic"`
	Delivered int      `json:"delivered"`
	Unread    int      `json:"unread"`
}

type payload struct {
	What      string    `json:"what"`
	Topic     string    `json:"topic"`
	Timestamp time.Time `json:"ts"`
	From      string    `json:"from,omitempty"`
	Seq       int       `json:"seq,omitempty"`
}

type envelope struct {
	Recipients []recipient `json:"recipients"`
	Payload    payload     `json:"payload"`
}

type signingClaims struct {
	Method     string `json:"method"`
	Path       string `json:"path"`
	BodySHA256 string `json:"body_sha256"`
	jwt.RegisteredClaims
}

func (h *webhookPush) Init(raw json.RawMessage) (bool, error) {
	if h.initialized {
		return false, errors.New("webhook push already initialized")
	}
	h.initialized = true
	if err := json.Unmarshal(raw, &h.config); err != nil {
		return false, errors.New("webhook push config invalid: " + err.Error())
	}
	if !h.config.Enabled {
		return false, nil
	}
	endpoint, err := url.Parse(h.config.Endpoint)
	if err != nil || endpoint.Host == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") ||
		endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return false, errors.New("webhook push endpoint invalid")
	}
	if h.config.KID == "" || h.config.Issuer == "" || h.config.Audience == "" || h.config.KeyFile == "" {
		return false, errors.New("webhook push service JWT config incomplete")
	}
	if h.config.LifetimeSec <= 0 || h.config.LifetimeSec > maxTokenLifetime {
		return false, errors.New("webhook push lifetime_sec must be within 1..60")
	}
	key, err := loadPrivateKey(h.config.KeyFile)
	if err != nil {
		return false, err
	}
	if h.config.Buffer <= 0 {
		h.config.Buffer = defaultBuffer
	}
	if h.config.TimeoutMS <= 0 {
		h.config.TimeoutMS = defaultTimeoutMS
	}
	h.endpoint = endpoint
	h.signer = key
	h.client = &http.Client{Timeout: time.Duration(h.config.TimeoutMS) * time.Millisecond}
	h.input = make(chan *push.Receipt, h.config.Buffer)
	h.channel = make(chan *push.ChannelReq, h.config.Buffer)
	h.stop = make(chan struct{})
	go h.run()
	return true, nil
}

func loadPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("webhook push private key unavailable")
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("webhook push private key invalid")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("webhook push private key invalid")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve.Params().Name != "P-256" {
		return nil, errors.New("webhook push private key must be P-256")
	}
	return key, nil
}

func (h *webhookPush) IsReady() bool                    { return h.input != nil }
func (h *webhookPush) Push() chan<- *push.Receipt       { return h.input }
func (h *webhookPush) Channel() chan<- *push.ChannelReq { return h.channel }
func (h *webhookPush) Stop() {
	if h.stop != nil {
		close(h.stop)
	}
}

func (h *webhookPush) run() {
	for {
		select {
		case receipt := <-h.input:
			// Success-path observability. Without it the adapter is silent unless
			// delivery fails, so "no log" cannot distinguish "never invoked" from
			// "worked fine" -- which is exactly what stalled the 2026-08-21
			// Production diagnosis: every checkable stage looked correct while no
			// device push ever arrived. Counts only: no user, topic, device or
			// binding identifier is printed.
			logs.Info.Println("webhook push: receipt received, recipients:", len(receipt.To))
			if err := h.deliver(receipt); err != nil {
				// Endpoint, Authorization, device IDs and receipt data are intentionally omitted.
				logs.Warn.Println("webhook push: delivery failed:", errorCode(err))
			} else {
				logs.Info.Println("webhook push: delivered")
			}
		case <-h.channel:
			// Device/channel registration remains Tinode's store concern. This adapter
			// sends receipts only and deliberately performs no downstream subscription RPC.
		case <-h.stop:
			return
		}
	}
}

func buildEnvelope(receipt *push.Receipt, devices map[t.Uid][]t.DeviceDef) envelope {
	out := envelope{Payload: payload{
		What: receipt.Payload.What, Topic: receipt.Payload.Topic,
		Timestamp: receipt.Payload.Timestamp, From: receipt.Payload.From, Seq: receipt.Payload.SeqId,
	}}
	for uid, target := range receipt.To {
		skip := make(map[string]struct{}, len(target.Devices))
		for _, id := range target.Devices {
			skip[id] = struct{}{}
		}
		ids := make([]string, 0, len(devices[uid]))
		for _, device := range devices[uid] {
			if device.DeviceId != "" {
				if _, online := skip[device.DeviceId]; !online {
					ids = append(ids, device.DeviceId)
				}
			}
		}
		if len(ids) == 0 {
			continue
		}
		topic := receipt.Payload.Topic
		if t.GetTopicCat(topic) == t.TopicCatP2P {
			topic, _ = t.P2PNameForUser(uid, topic)
		}
		out.Recipients = append(out.Recipients, recipient{
			User: uid.UserId(), Devices: ids, Topic: topic,
			Delivered: target.Delivered, Unread: target.Unread,
		})
	}
	return out
}

func (h *webhookPush) deliver(receipt *push.Receipt) error {
	uids := make([]t.Uid, 0, len(receipt.To))
	for uid := range receipt.To {
		uids = append(uids, uid)
	}
	devices, _, err := store.Devices.GetAll(uids...)
	if err != nil {
		return errors.New("device_store")
	}
	env := buildEnvelope(receipt, devices)
	// Recipients can be dropped here even when the receipt was well formed: a user
	// with no registered device, or one whose devices all appear in the delivered
	// set, yields an empty list. Distinguishing that from a transport failure needs
	// its own reading. Counts only, never the identifiers themselves.
	logs.Info.Println("webhook push: envelope built, users:", len(receipt.To),
		"recipients:", len(env.Recipients))
	body, err := json.Marshal(env)
	if err != nil {
		return errors.New("encode")
	}
	if bytes.Contains(body, []byte(`"content"`)) || bytes.Contains(body, []byte(`"rc"`)) {
		return errors.New("content_guard")
	}
	token, err := h.sign(http.MethodPost, h.endpoint.EscapedPath(), body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, h.endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.client.Do(req)
	if err != nil {
		return errors.New("transport")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("http_status")
	}
	return nil
}

func (h *webhookPush) sign(method, path string, body []byte) (string, error) {
	now := time.Now()
	sum := sha256.Sum256(body)
	jti := newJTI()
	if jti == "" {
		return "", errors.New("jti_generation")
	}
	claims := signingClaims{
		Method: method, Path: path, BodySHA256: hex.EncodeToString(sum[:]),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: h.config.Issuer, Audience: jwt.ClaimStrings{h.config.Audience},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Duration(h.config.LifetimeSec) * time.Second)),
			ID:        jti,
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = h.config.KID
	return token.SignedString(h.signer)
}

func newJTI() string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return ""
	}
	return hex.EncodeToString(raw)
}

func errorCode(err error) string {
	if err == nil {
		return "none"
	}
	return err.Error()
}

func init() { push.Register("webhook", &handler) }
