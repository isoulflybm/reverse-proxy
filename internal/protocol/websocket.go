package protocol

import "github.com/gorilla/websocket"

// WebSocketWriter adapts a gorilla connection to io.Writer so that each call
// to Write produces exactly one binary WebSocket message.
type WebSocketWriter struct {
	Conn *websocket.Conn
}

func (w WebSocketWriter) Write(p []byte) (int, error) {
	if err := w.Conn.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}
