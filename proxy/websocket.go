package proxy

import (
	"bufio"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
	log "github.com/sirupsen/logrus"
)

type webSocketHandler struct {
	proxy *Proxy
}

func newWebSocketHandler(proxy *Proxy) *webSocketHandler {
	return &webSocketHandler{proxy: proxy}
}

// connResponseWriter 自定义 ResponseWriter，包装 net.Conn
// 用于让 websocket.Upgrader 能够升级连接
type connResponseWriter struct {
	conn        net.Conn
	header      http.Header
	statusCode  int
	wroteHeader bool
}

func newConnResponseWriter(conn net.Conn) *connResponseWriter {
	return &connResponseWriter{
		conn:   conn,
		header: make(http.Header),
	}
}

func (w *connResponseWriter) Header() http.Header {
	return w.header
}

func (w *connResponseWriter) Write(data []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.conn.Write(data)
}

func (w *connResponseWriter) WriteHeader(statusCode int) {
	w.wroteHeader = true
	w.statusCode = statusCode
}

// Hijack 劫持连接，返回底层的 net.Conn 和 bufio.ReadWriter
// websocket.Upgrader.Upgrade() 需要调用这个方法
func (w *connResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	buf := bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn))
	return w.conn, buf, nil
}

// handle 处理 WebSocket 连接
// serverConn: 与服务器的连接（已经建立 TCP 连接）
// clientConn: 与客户端的连接（已经完成 CONNECT，客户端发送了 WebSocket 握手请求）
func (h *webSocketHandler) handle(serverConn, clientConn net.Conn, f *Flow) error {
	// 步骤 1: 读取客户端握手请求
	buf := bufio.NewReader(clientConn)
	clientReq, err := http.ReadRequest(buf)
	if err != nil {
		log.Errorf("Failed to read client handshake: %v", err)
		return err
	}

	log.Debugf("Client WebSocket handshake: %s %s", clientReq.Method, clientReq.URL.Path)

	// 步骤 2: 使用 Dialer 连接到服务器
	dialer := &websocket.Dialer{
		NetDial: func(network, addr string) (net.Conn, error) {
			return serverConn, nil
		},
		// 使用已有的连接，不需要重新拨号
		HandshakeTimeout: 0,
	}

	serverURL := "ws://" + clientReq.Host + clientReq.URL.RequestURI()
	log.Debugf("Connecting to server: %s", serverURL)

	// Dialer 会自动添加所有必需的 WebSocket 握手头
	// 我们不传递 clientReq.Header，避免重复头的错误
	serverWS, _, err := dialer.Dial(serverURL, nil)
	if err != nil {
		log.Errorf("Failed to dial server: %v", err)
		return err
	}
	defer serverWS.Close()

	log.Debugf("Server WebSocket connected, subprotocol: %s", serverWS.Subprotocol())

	// 步骤 3: 使用 Upgrader 升级客户端连接
	respWriter := newConnResponseWriter(clientConn)

	upgrader := &websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
		CheckOrigin: func(r *http.Request) bool {
			return true // 代理模式下总是允许
		},
	}

	clientWS, err := upgrader.Upgrade(respWriter, clientReq, nil)
	if err != nil {
		log.Errorf("Failed to upgrade client connection: %v", err)
		return err
	}
	defer clientWS.Close()

	log.Debugf("Client WebSocket upgraded successfully")

	wsData := newWebSocketData()
	f.WebScoket = wsData

	for _, addon := range h.proxy.Addons {
		addon.WebSocketStart(f)
	}

	// 步骤 4: 双向转发消息
	return h.forwardMessages(clientWS, serverWS, f)
}

// forwardMessages relays messages both ways until either side ends. Each
// message goes through the addons, which may rewrite it into several
// frames, reply to its sender, or end the socket. When one direction
// ends, both connections are closed and the other direction is waited
// for, so WebSocketEnd runs after the last message the addons saw.
func (h *webSocketHandler) forwardMessages(clientWS, serverWS *websocket.Conn, f *Flow) error {
	client, server := &wsConn{Conn: clientWS, client: true}, &wsConn{Conn: serverWS}
	errChan := make(chan error, 2)
	go h.relay(f, client, server, true, errChan)
	go h.relay(f, server, client, false, errChan)

	// 等待任一方向出错或关闭
	err := <-errChan
	client.Close()
	server.Close()
	<-errChan
	for _, addon := range h.proxy.Addons {
		addon.WebSocketEnd(f)
	}
	return err
}

// relay reads from's messages and sends what the addons make of them: the
// replies back to from, the frames on to. When from ends, to is closed
// before the end is reported, so the close frame is out before the
// handler tears the connections down. An addon's end sends both sides
// their close frame (the client with the addon's reason) before either
// connection is closed.
func (h *webSocketHandler) relay(f *Flow, from, to *wsConn, fromClient bool, errChan chan<- error) {
	code, reason := websocket.CloseNormalClosure, ""
	ended := false // an addon ended the socket
	var result error
	defer func() {
		if ended {
			// Both sides are told before either connection goes: closing
			// one side's connection takes the other's with it.
			from.sendClose(code, reason)
			to.sendClose(code, reason)
			from.Close()
		} else {
			to.sendClose(code, reason)
		}
		to.Close()
		errChan <- result
	}()
	dir := "Server -> Client"
	if fromClient {
		dir = "Client -> Server"
	}
	for {
		msgType, msg, err := from.ReadMessage()
		if err != nil {
			// A normal close, or our own close of this side (the other
			// direction ended the socket), is no error.
			if !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) && !errors.Is(err, net.ErrClosed) {
				result = err
			}
			return
		}
		d := f.WebScoket.dispatch(msgType, msg, fromClient, func() {
			for _, addon := range h.proxy.Addons {
				addon.WebSocketMessage(f)
			}
		})
		if err := from.write(msgType, d.reply); err != nil {
			log.Errorf("%s: reply write error: %v", dir, err)
			result = err
			return
		}
		if err := to.write(msgType, d.relay); err != nil {
			log.Errorf("%s: Write error: %v", dir, err)
			result = err
			return
		}
		if d.closeCode != 0 {
			code, reason, ended = d.closeCode, d.closeReason, true
			return
		}
	}
}

// wsConn is one side of a relayed socket. Both relay directions write to
// it (the other side's messages, replies to its own), so writes are
// serialized.
type wsConn struct {
	*websocket.Conn
	// client says this is the client's side: only it is told why an addon
	// ended the socket.
	client bool
	mu     sync.Mutex
}

// write sends frames as messages of msgType, in order.
func (c *wsConn) write(msgType int, frames [][]byte) error {
	if len(frames) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, fr := range frames {
		if err := c.WriteMessage(msgType, fr); err != nil {
			return err
		}
	}
	return nil
}

// maxCloseReason is the longest reason a close frame carries (RFC 6455:
// a control payload is at most 125 bytes, two of them the code).
const maxCloseReason = 123

// sendClose sends this side a close frame of code and reason; the
// server's side is closed normally, without the reason (it may say what
// an addon judged of the client's messages). It does not wait for a write
// in progress: gorilla sends control frames concurrently with writers,
// bounded by the deadline.
func (c *wsConn) sendClose(code int, reason string) {
	if !c.client {
		code, reason = websocket.CloseNormalClosure, ""
	}
	if len(reason) > maxCloseReason {
		reason = reason[:maxCloseReason]
		for !utf8.ValidString(reason) {
			reason = reason[:len(reason)-1]
		}
	}
	c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second)) //nolint:errcheck
}

func (h *webSocketHandler) handleWSS(res http.ResponseWriter, req *http.Request) error {
	// 修复 WebSocket URL，确保包含完整的 scheme 和 host
	serverURL := "wss://" + req.Host + req.URL.RequestURI()
	log.Debugf("Connecting to WSS server: %s", serverURL)
	if parsedURL, err := url.Parse(serverURL); err == nil {
		req.URL = parsedURL
	}

	connCtx := req.Context().Value(connContextKey).(*ConnContext)

	// 步骤 1: 获取上游连接
	plainConn, err := h.proxy.getUpstreamConn(req.Context(), req)
	if err != nil {
		log.Errorf("Failed to get upstream connection: %v", err)
		return err
	}

	// 步骤 2: 创建并初始化 ServerConn
	serverConn := newServerConn()
	serverConn.Address = req.Host
	serverConn.Conn = &wrapServerConn{
		Conn:    plainConn,
		proxy:   h.proxy,
		connCtx: connCtx,
	}
	connCtx.ServerConn = serverConn

	// 步骤 3: 调用 addon 的 ServerConnected 回调
	for _, addon := range connCtx.proxy.Addons {
		addon.ServerConnected(connCtx)
	}

	// 步骤 4: 创建 Dialer，使用自定义 NetDial
	dialer := &websocket.Dialer{
		NetDial: func(network, addr string) (net.Conn, error) {
			return serverConn.Conn, nil
		},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: h.proxy.Opts.SslInsecure,
		},
	}

	// Forward original request headers to the upstream WebSocket server so that
	// authentication (Authorization, Cookie, etc.) and subprotocol negotiation
	// are preserved. Strip only the headers that gorilla's Dialer generates
	// itself to avoid duplicates. Note: Sec-WebSocket-Protocol is NOT stripped
	// here because gorilla Dialer does NOT add it automatically — it must be
	// forwarded explicitly so the server sees the subprotocol the client wants
	// (e.g. "binary" for terminal emulators). Missing it causes immediate
	// close 1006 from servers that require a specific subprotocol.
	wsSkipHeaders := map[string]bool{
		"Upgrade":                  true,
		"Connection":               true,
		"Sec-Websocket-Key":        true,
		"Sec-Websocket-Version":    true,
		"Sec-Websocket-Extensions": true,
	}
	upstreamHeaders := make(http.Header)
	for k, v := range req.Header {
		if !wsSkipHeaders[http.CanonicalHeaderKey(k)] {
			upstreamHeaders[k] = v
		}
	}
	serverWS, _, err := dialer.Dial(serverURL, upstreamHeaders)
	if err != nil {
		log.Errorf("Failed to dial WSS server: %v", err)
		return err
	}
	defer serverWS.Close()

	upgrader := &websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
		CheckOrigin: func(r *http.Request) bool {
			return true // 代理模式下总是允许
		},
	}

	// Echo the subprotocol negotiated with the upstream server back to the
	// client. Without this Chrome closes the connection if the server selected
	// a specific subprotocol (e.g. "binary") that the client expects confirmed.
	var upgradeResponseHeaders http.Header
	if sub := serverWS.Subprotocol(); sub != "" {
		upgradeResponseHeaders = http.Header{"Sec-Websocket-Protocol": {sub}}
	}

	clientWS, err := upgrader.Upgrade(res, req, upgradeResponseHeaders)
	if err != nil {
		log.Errorf("Failed to upgrade client connection: %v", err)
		return err
	}
	defer clientWS.Close()

	log.Debugf("Client WSS upgraded successfully")

	wsData := newWebSocketData()
	f := newFlow()
	f.Request = newRequest(req)
	f.ConnContext = connCtx
	f.WebScoket = wsData
	defer f.finish()

	for _, addon := range h.proxy.Addons {
		addon.WebSocketStart(f)
	}

	// 双向转发消息
	return h.forwardMessages(clientWS, serverWS, f)
}
