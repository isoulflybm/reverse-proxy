// Package protocol describes the framing used by the tunnel.
//
// One WebSocket message carries one or more frames:
//
//	[1 byte type][8 bytes stream id][4 bytes payload length][payload]
//
// Stream id and length are big endian. A single WebSocket connection can carry
// many concurrent HTTP streams. A whole request (or response) is sent as one
// message so frames of different streams never interleave.
package protocol

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
	"sync"
)

type FrameType byte

const (
	FrameRequest      FrameType = 1 // server -> client, HTTP request metadata
	FrameRequestBody  FrameType = 2 // both directions, raw body chunk
	FrameRequestEnd   FrameType = 3 // server -> client, request body finished
	FrameResponseHead FrameType = 4 // client -> server, HTTP response metadata
	FrameResponseBody FrameType = 5 // both directions, raw body chunk
	FrameResponseEnd  FrameType = 6 // client -> server, response body finished
	FrameError        FrameType = 7 // both directions, JSON ErrorPayload
	FrameWSData       FrameType = 8 // both directions, [1 byte ws message type][data]
	FrameWSEnd        FrameType = 9 // both directions, websocket stream finished
)

const (
	HeaderSize     = 13
	MaxPayloadSize = 8 << 20 // 8 MiB per frame
	ChunkSize      = 32 << 10
)

type Frame struct {
	Type     FrameType
	StreamID uint64
	Payload  []byte
}

type RequestMeta struct {
	Method string      `json:"method"`
	Path   string      `json:"path"` // path and query of the original request
	Host   string      `json:"host"` // original Host header
	Header http.Header `json:"header"`
}

type ResponseMeta struct {
	Status int         `json:"status"`
	Header http.Header `json:"header"`
}

type ErrorPayload struct {
	Message string `json:"message"`
}

// AppendFrame appends one frame to a buffer.
func AppendFrame(buf *bytes.Buffer, typ FrameType, streamID uint64, payload []byte) error {
	if len(payload) > MaxPayloadSize {
		return io.ErrShortBuffer
	}
	var hdr [HeaderSize]byte
	hdr[0] = byte(typ)
	binary.BigEndian.PutUint64(hdr[1:9], streamID)
	binary.BigEndian.PutUint32(hdr[9:HeaderSize], uint32(len(payload)))
	buf.Write(hdr[:])
	buf.Write(payload)
	return nil
}

// FrameWriter serializes writes to a single WebSocket connection.
// gorilla/websocket allows one concurrent writer, so all frames go through it.
type FrameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func NewFrameWriter(w io.Writer) *FrameWriter {
	return &FrameWriter{w: w}
}

func (w *FrameWriter) WriteFrame(typ FrameType, streamID uint64, payload []byte) error {
	return w.WriteFrames(Frame{Type: typ, StreamID: streamID, Payload: payload})
}

// WriteFrames writes several frames as a single WebSocket message.
func (w *FrameWriter) WriteFrames(frames ...Frame) error {
	var buf bytes.Buffer
	for _, frame := range frames {
		if err := AppendFrame(&buf, frame.Type, frame.StreamID, frame.Payload); err != nil {
			return err
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := w.w.Write(buf.Bytes())
	return err
}

// ReadFrame reads one frame from a WebSocket message reader. io.EOF means
// the message ended cleanly; the caller should continue with the next message.
func ReadFrame(r io.Reader) (FrameType, uint64, []byte, error) {
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	streamID := binary.BigEndian.Uint64(hdr[1:9])
	length := binary.BigEndian.Uint32(hdr[9:HeaderSize])
	if length > MaxPayloadSize {
		return 0, 0, nil, io.ErrShortBuffer
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, 0, nil, err
	}
	return FrameType(hdr[0]), streamID, payload, nil
}

var hopByHop = map[string]struct{}{
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
	"content-length":      {}, // recomputed by net/http
}

// SanitizeHeaders drops hop-by-hop headers that must not travel through a proxy.
func SanitizeHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for key, values := range h {
		if _, skip := hopByHop[strings.ToLower(key)]; skip {
			continue
		}
		for _, value := range values {
			out.Add(key, value)
		}
	}
	return out
}
