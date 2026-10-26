package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	uuid "github.com/satori/go.uuid"
)

// flow http request
type Request struct {
	Method string
	URL    *url.URL
	Proto  string
	Header http.Header
	Body   []byte

	raw *http.Request
}

func newRequest(req *http.Request) *Request {
	return &Request{
		Method: req.Method,
		URL:    req.URL,
		Proto:  req.Proto,
		Header: req.Header,
		raw:    req,
	}
}

func (r *Request) Raw() *http.Request {
	return r.raw
}

func (req *Request) MarshalJSON() ([]byte, error) {
	r := make(map[string]interface{})
	r["method"] = req.Method
	r["url"] = req.URL.String()
	r["proto"] = req.Proto
	r["header"] = req.Header
	return json.Marshal(r)
}

func (req *Request) UnmarshalJSON(data []byte) error {
	r := make(map[string]interface{})
	err := json.Unmarshal(data, &r)
	if err != nil {
		return err
	}

	rawurl, ok := r["url"].(string)
	if !ok {
		return errors.New("url parse error")
	}
	u, err := url.Parse(rawurl)
	if err != nil {
		return err
	}

	rawheader, ok := r["header"].(map[string]interface{})
	if !ok {
		return errors.New("rawheader parse error")
	}

	header := make(map[string][]string)
	for k, v := range rawheader {
		vals, ok := v.([]interface{})
		if !ok {
			return errors.New("header parse error")
		}

		svals := make([]string, 0)
		for _, val := range vals {
			sval, ok := val.(string)
			if !ok {
				return errors.New("header parse error")
			}
			svals = append(svals, sval)
		}
		header[k] = svals
	}

	*req = Request{
		Method: r["method"].(string),
		URL:    u,
		Proto:  r["proto"].(string),
		Header: header,
	}
	return nil
}

// flow http response
type Response struct {
	StatusCode int         `json:"statusCode"`
	Header     http.Header `json:"header"`
	Body       []byte      `json:"-"`
	BodyReader io.Reader

	close bool // connection close
}

// flow
type Flow struct {
	Id          uuid.UUID
	ConnContext *ConnContext
	Request     *Request
	Response    *Response
	WebScoket   *WebSocketData
	SSE         *SSEData // Server-Sent Events data

	// https://docs.mitmproxy.org/stable/overview-features/#streaming
	// 如果为 true，则不缓冲 Request.Body 和 Response.Body，且不进入之后的 Addon.Request 和 Addon.Response
	Stream            bool
	UseSeparateClient bool // use separate http client to send http request
	StartTime         time.Time
	done              chan struct{}
}

func newFlow() *Flow {
	return &Flow{
		Id:        uuid.NewV4(),
		StartTime: time.Now(),
		done:      make(chan struct{}),
	}
}

func (f *Flow) Done() <-chan struct{} {
	return f.done
}

func (f *Flow) finish() {
	close(f.done)
}

func (f *Flow) MarshalJSON() ([]byte, error) {
	j := make(map[string]interface{})
	j["id"] = f.Id
	j["request"] = f.Request
	j["response"] = f.Response
	return json.Marshal(j)
}

type WebSocketMessage struct {
	Type       int
	Content    []byte
	FromClient bool
	Timestamp  time.Time

	// Frames, when an addon sets it, are the messages relayed in place of
	// Content, in order and of the message's type; an empty non-nil slice
	// relays nothing. nil relays Content (nil Content: nothing).
	Frames [][]byte
	// Reply are messages sent back to the side this message came from,
	// before anything is relayed (a refusal the sender reads).
	Reply [][]byte
}

func (m *WebSocketMessage) MarshalJSON() ([]byte, error) {
	typeAlias := struct {
		Type       int    `json:"type"`
		Content    string `json:"content"`    // base64 encoded
		FromClient bool   `json:"fromClient"`
		Timestamp  string `json:"timestamp"`
	}{
		Type:       m.Type,
		Content:    string(m.Content), // []byte 会被编码为 base64
		FromClient: m.FromClient,
		Timestamp:  m.Timestamp.Format(time.RFC3339Nano),
	}
	return json.Marshal(typeAlias)
}

func newWebSocketMessage(msgType int, content []byte, fromClient bool) *WebSocketMessage {
	return &WebSocketMessage{
		Type:       msgType,
		Content:    content,
		FromClient: fromClient,
		Timestamp:  time.Now(),
	}
}

type WebSocketData struct {
	// Messages holds the last message only: a socket lives as long as its
	// client, and keeping every message kept every conversation it carried.
	Messages []*WebSocketMessage
	// Count is how many messages the socket carried.
	Count int
	// CurrentMsg is the message that triggered the current WebSocketMessage callback.
	// Set by the relay under the lock before calling addons; read by addons
	// directly (no lock needed — the relay holds it for the duration).
	CurrentMsg *WebSocketMessage

	// closeCode and closeReason are an addon's request to end the socket
	// once the current message's frames are relayed (Close).
	closeCode   int
	closeReason string

	mu sync.Mutex
}

func newWebSocketData() *WebSocketData {
	return &WebSocketData{
		Messages: make([]*WebSocketMessage, 0, 1),
	}
}

// Close asks the proxy to end the socket on both sides with code and
// reason once the current message's frames and replies are sent. Call it
// from WebSocketMessage only (the dispatch lock is held).
func (wsData *WebSocketData) Close(code int, reason string) {
	wsData.closeCode, wsData.closeReason = code, reason
}

// wsDispatch is what one dispatched message turned into.
type wsDispatch struct {
	relay       [][]byte // relayed onward, in order
	reply       [][]byte // sent back to the sender
	closeCode   int      // non-zero: end the socket after sending
	closeReason string
}

// dispatch records the message, runs the addons on it under the lock and
// returns what to send: the addons' frames (or the content they left),
// their replies, and whether to end the socket. The lock is held for the
// duration of dispatch — addons must NOT acquire it; defer guarantees the
// unlock even on panic.
func (wsData *WebSocketData) dispatch(msgType int, content []byte, fromClient bool, run func()) wsDispatch {
	msg := newWebSocketMessage(msgType, content, fromClient)
	wsData.mu.Lock()
	defer wsData.mu.Unlock()
	wsData.Messages = append(wsData.Messages[:0], msg)
	wsData.Count++
	wsData.CurrentMsg = msg
	run()
	d := wsDispatch{reply: msg.Reply, closeCode: wsData.closeCode, closeReason: wsData.closeReason}
	switch {
	case msg.Frames != nil:
		d.relay = msg.Frames
	case msg.Content != nil:
		d.relay = [][]byte{msg.Content}
	}
	return d
}

// SSEEvent represents a single Server-Sent Event
type SSEEvent struct {
	ID      string    `json:"id,omitempty"`      // event id
	Event   string    `json:"event,omitempty"`   // event type (default: "message")
	Data    string    `json:"data"`              // event data
	Retry   int       `json:"retry,omitempty"`   // retry interval in milliseconds
	Raw     string    `json:"raw"`               // raw event text
	Time    time.Time `json:"timestamp"`         // when this event was received
}

// SSEData holds all SSE events for a flow
type SSEData struct {
	Events []*SSEEvent

	mu sync.Mutex
}

func newSSEData() *SSEData {
	return &SSEData{
		Events: make([]*SSEEvent, 0),
	}
}

func (sseData *SSEData) addEvent(event *SSEEvent) {
	sseData.mu.Lock()
	defer sseData.mu.Unlock()
	sseData.Events = append(sseData.Events, event)
}

