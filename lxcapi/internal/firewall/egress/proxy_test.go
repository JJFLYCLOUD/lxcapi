package egress

import (
	"net"
	"testing"
	"time"
)

func TestActivityConnTouchesOnReadWrite(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	act := &activityTracker{}
	act.touch()
	before := act.lastTime()
	time.Sleep(2 * time.Millisecond)

	wrapped := &activityConn{Conn: client, act: act}
	go func() { _, _ = server.Write([]byte("x")) }()
	buf := make([]byte, 1)
	if _, err := wrapped.Read(buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !act.lastTime().After(before) {
		t.Fatal("activity timestamp was not refreshed after read")
	}

	before = act.lastTime()
	time.Sleep(2 * time.Millisecond)
	go func() {
		b := make([]byte, 1)
		_, _ = server.Read(b)
	}()
	if _, err := wrapped.Write([]byte("y")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if !act.lastTime().After(before) {
		t.Fatal("activity timestamp was not refreshed after write")
	}
}

func TestActivityTrackerIdle(t *testing.T) {
	act := &activityTracker{}
	act.touch()
	if time.Since(act.lastTime()) > time.Second {
		t.Fatal("fresh tracker should not look idle")
	}
	act.last.Store(time.Now().Add(-proxyIdleTimeout - time.Second).UnixNano())
	if time.Since(act.lastTime()) < proxyIdleTimeout {
		t.Fatal("old tracker should look idle")
	}
}
