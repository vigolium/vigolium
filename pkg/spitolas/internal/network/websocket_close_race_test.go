package network

import (
	"sync"
	"testing"

	"github.com/go-rod/rod/lib/proto"
)

// Frames keep arriving on the capture goroutine while Close runs on another.
// Run under -race: onWebSocketFrame must read the writer under the capture
// mutex, the way Close clears it.
func TestWebSocketFrameDuringClose(t *testing.T) {
	sink := &frameSink{}
	c := &Capture{writer: sink}
	c.onWebSocketCreated(&proto.NetworkWebSocketCreated{RequestID: "a", URL: "wss://app.test/live"})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			c.onWebSocketFrame("a", FrameSent, &proto.NetworkWebSocketFrame{Opcode: 1, PayloadData: "x"})
		}
	}()
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	wg.Wait()

	before := len(sink.frames)
	c.onWebSocketFrame("a", FrameSent, &proto.NetworkWebSocketFrame{Opcode: 1, PayloadData: "late"})
	if len(sink.frames) != before {
		t.Error("a frame was written after Close")
	}
}
