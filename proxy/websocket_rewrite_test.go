package proxy

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// rewriteAddon rewrites messages the way a governing addon does: a client
// "split" goes on as two frames, a client "refuse" is answered and dropped,
// a server message with "end" is relayed and then ends the socket.
type rewriteAddon struct {
	BaseAddon
	mu   sync.Mutex
	last *WebSocketData
}

func (a *rewriteAddon) WebSocketMessage(f *Flow) {
	m := f.WebScoket.CurrentMsg
	a.mu.Lock()
	a.last = f.WebScoket
	a.mu.Unlock()
	switch {
	case m.FromClient && string(m.Content) == "split":
		m.Frames = [][]byte{[]byte("part-1"), []byte("part-2")}
	case m.FromClient && string(m.Content) == "refuse":
		m.Content = nil
		m.Reply = [][]byte{[]byte("refused: policy")}
	case m.FromClient && string(m.Content) == "bye":
		m.Content = nil
		f.WebScoket.Close(websocket.ClosePolicyViolation, "prompt refused")
	case m.FromClient && string(m.Content) == "hold":
		m.Frames = [][]byte{}
	case !m.FromClient && strings.Contains(string(m.Content), "end"):
		m.Frames = [][]byte{[]byte("last words")}
		f.WebScoket.Close(websocket.ClosePolicyViolation, strings.Repeat("r", 200))
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func dialThroughProxy(t *testing.T, addon Addon, upstream func(*websocket.Conn)) (*websocket.Conn, func()) {
	t.Helper()
	srv := testTLSWebSocketServer(t, upstream)
	addr := freeAddr(t)
	p, err := NewProxy(&Options{Addr: addr, SslInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	p.AddAddon(addon)
	go p.Start() //nolint:errcheck
	time.Sleep(100 * time.Millisecond)
	proxyURL, _ := url.Parse("http://" + addr)
	d := &websocket.Dialer{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, HandshakeTimeout: 5 * time.Second}
	conn, _, err := d.Dial("wss://"+srv.Addr()+"/ws", nil)
	if err != nil {
		p.Close()
		srv.Close()
		t.Fatal(err)
	}
	return conn, func() { conn.Close(); p.Close(); srv.Close() }
}

func readText(t *testing.T, c *websocket.Conn) string {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	_, b, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(b)
}

// A message an addon turns into several frames is relayed as that many
// messages; one it answers goes back to its sender and never on; one it
// holds goes nowhere.
func TestWebSocketAddonFramesAndReply(t *testing.T) {
	var mu sync.Mutex
	var got []string
	conn, done := dialThroughProxy(t, &rewriteAddon{}, func(c *websocket.Conn) {
		defer c.Close()
		for {
			mt, b, err := c.ReadMessage()
			if err != nil {
				return
			}
			mu.Lock()
			got = append(got, string(b))
			mu.Unlock()
			c.WriteMessage(mt, append([]byte("echo "), b...)) //nolint:errcheck
		}
	})
	defer done()

	conn.WriteMessage(websocket.TextMessage, []byte("refuse")) //nolint:errcheck
	if r := readText(t, conn); r != "refused: policy" {
		t.Fatalf("reply = %q", r)
	}
	conn.WriteMessage(websocket.TextMessage, []byte("hold"))  //nolint:errcheck
	conn.WriteMessage(websocket.TextMessage, []byte("split")) //nolint:errcheck
	if a, b := readText(t, conn), readText(t, conn); a != "echo part-1" || b != "echo part-2" {
		t.Fatalf("split echoes = %q, %q", a, b)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(got, ",") != "part-1,part-2" {
		t.Fatalf("upstream got %q: a refused or held message reached it", got)
	}
}

// An addon ending the socket relays the message's frames first, then
// closes the client with its code and reason (cut to a control frame).
func TestWebSocketAddonClose(t *testing.T) {
	a := &rewriteAddon{}
	conn, done := dialThroughProxy(t, a, func(c *websocket.Conn) {
		defer c.Close()
		for i := 0; i < 3; i++ {
			c.WriteMessage(websocket.TextMessage, []byte("chunk")) //nolint:errcheck
		}
		c.WriteMessage(websocket.TextMessage, []byte("the end")) //nolint:errcheck
		c.WriteMessage(websocket.TextMessage, []byte("after"))   //nolint:errcheck
		time.Sleep(time.Second)
	})
	defer done()

	for i := 0; i < 3; i++ {
		if r := readText(t, conn); r != "chunk" {
			t.Fatalf("message %d = %q", i, r)
		}
	}
	if r := readText(t, conn); r != "last words" {
		t.Fatalf("frames before close = %q", r)
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	_, b, err := conn.ReadMessage()
	ce, ok := err.(*websocket.CloseError)
	if !ok {
		t.Fatalf("after close: msg %q err %v, want a close error", b, err)
	}
	if ce.Code != websocket.ClosePolicyViolation || len(ce.Text) != maxCloseReason {
		t.Fatalf("close = %d %q", ce.Code, ce.Text)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.last.Count != 4 || len(a.last.Messages) != 1 {
		t.Fatalf("history: count %d, kept %d messages", a.last.Count, len(a.last.Messages))
	}
}

// An addon ending the socket on a client message closes the client with
// its code and reason too, and the message never reaches the server.
func TestWebSocketAddonCloseFromClient(t *testing.T) {
	var mu sync.Mutex
	var got []string
	conn, done := dialThroughProxy(t, &rewriteAddon{}, func(c *websocket.Conn) {
		defer c.Close()
		for {
			_, b, err := c.ReadMessage()
			if err != nil {
				return
			}
			mu.Lock()
			got = append(got, string(b))
			mu.Unlock()
		}
	})
	defer done()
	conn.WriteMessage(websocket.TextMessage, []byte("bye")) //nolint:errcheck
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))   //nolint:errcheck
	_, b, err := conn.ReadMessage()
	ce, ok := err.(*websocket.CloseError)
	if !ok || ce.Code != websocket.ClosePolicyViolation || ce.Text != "prompt refused" {
		t.Fatalf("after refusal: msg %q err %v", b, err)
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 0 {
		t.Fatalf("server got %q", got)
	}
}

// endOrderAddon judges a server message slowly and notes when the socket
// ended relative to it.
type endOrderAddon struct {
	BaseAddon
	mu                sync.Mutex
	judged            bool
	endedAfterJudging bool
	ended             chan struct{}
}

func (a *endOrderAddon) WebSocketMessage(f *Flow) {
	if !f.WebScoket.CurrentMsg.FromClient {
		time.Sleep(300 * time.Millisecond)
		a.mu.Lock()
		a.judged = true
		a.mu.Unlock()
	}
}

func (a *endOrderAddon) WebSocketEnd(*Flow) {
	a.mu.Lock()
	a.endedAfterJudging = a.judged
	a.mu.Unlock()
	close(a.ended)
}

// The socket ends after the last message the addons are judging: a client
// gone while an answer is judged does not end the socket under it.
func TestWebSocketEndAfterInFlightMessage(t *testing.T) {
	a := &endOrderAddon{ended: make(chan struct{})}
	conn, done := dialThroughProxy(t, a, func(c *websocket.Conn) {
		defer c.Close()
		c.WriteMessage(websocket.TextMessage, []byte("answer")) //nolint:errcheck
		time.Sleep(time.Second)
	})
	defer done()
	time.Sleep(50 * time.Millisecond) // the answer is being judged
	conn.Close()
	select {
	case <-a.ended:
	case <-time.After(3 * time.Second):
		t.Fatal("socket never ended")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.endedAfterJudging {
		t.Fatal("WebSocketEnd ran while a message was still being judged")
	}
}

// The server is closed normally when an addon ends the socket: the reason
// is the client's to read, never the provider's.
func TestWebSocketAddonCloseReasonOnlyToClient(t *testing.T) {
	got := make(chan error, 1)
	conn, done := dialThroughProxy(t, &rewriteAddon{}, func(c *websocket.Conn) {
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
		_, _, err := c.ReadMessage()
		got <- err
	})
	defer done()
	conn.WriteMessage(websocket.TextMessage, []byte("bye")) //nolint:errcheck
	select {
	case err := <-got:
		ce, ok := err.(*websocket.CloseError)
		if !ok || ce.Code != websocket.CloseNormalClosure || ce.Text != "" {
			t.Fatalf("server saw %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server never saw the close")
	}
}
