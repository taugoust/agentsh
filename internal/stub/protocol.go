package stub

import (
	"encoding/binary"
	"fmt"
	"io"
)

// Wire protocol between the supervisor and agentsh-stub, which a redirected execve runs in
// the tracee. Frame format: [1 byte type][4 bytes length big-endian][payload]
const (
	// MsgExec (server -> stub) carries an ExecRequest as JSON. The stub execs it in the
	// tracee, so the redirect target runs where the original command would have: in the
	// same jail, directory and environment.
	MsgExec = byte(0x08)
)

// ExecRequest is what a redirected execve runs instead.
type ExecRequest struct {
	// Path is the program. Without a slash it is looked up on the tracee's PATH.
	Path string `json:"path"`
	// Argv is the full argument vector, argv[0] included.
	Argv []string `json:"argv"`
	// Env overrides variables of the tracee's environment.
	Env map[string]string `json:"env,omitempty"`
}

// headerSize is the size of the frame header: 1 byte type + 4 bytes length.
const headerSize = 5

// MakeFrame constructs a wire protocol frame from a message type and payload.
func MakeFrame(msgType byte, payload []byte) []byte {
	frame := make([]byte, headerSize+len(payload))
	frame[0] = msgType
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)))
	copy(frame[headerSize:], payload)
	return frame
}

// ReadFrame reads a single wire protocol frame from the reader, returning
// the message type and payload. Returns io.EOF if the connection is closed.
func ReadFrame(r io.Reader) (msgType byte, payload []byte, err error) {
	header := make([]byte, headerSize)
	if _, err = io.ReadFull(r, header); err != nil {
		return 0, nil, err
	}
	msgType = header[0]
	length := binary.BigEndian.Uint32(header[1:5])

	// Sanity check: reject frames larger than 16 MiB.
	const maxPayload = 16 << 20
	if length > maxPayload {
		return 0, nil, fmt.Errorf("frame payload too large: %d bytes", length)
	}

	payload = make([]byte, length)
	if length > 0 {
		if _, err = io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return msgType, payload, nil
}
