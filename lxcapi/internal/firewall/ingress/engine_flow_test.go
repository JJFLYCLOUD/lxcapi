package ingress

import (
	"net"
	"testing"
)

func testFlowKey() flowKey {
	return makeFlowKey(
		net.ParseIP("10.0.0.2"), 40000,
		net.ParseIP("10.0.0.3"), 443,
	)
}

// analyze 只关心是否需要检测；blocked 由专门用例覆盖。
func analyze(e *Engine, key flowKey, seq uint32, syn bool, payloadLen int) bool {
	do, _ := e.tcpFlowDecision(key, seq, syn, payloadLen)
	return do
}

func TestTCPFlowAnalyzeOnlyFirstPayload(t *testing.T) {
	e := NewEngine()
	key := testFlowKey()
	const isn uint32 = 1000

	if analyze(e, key, isn, true, 0) {
		t.Fatal("SYN without payload must not be analyzed")
	}
	if analyze(e, key, isn+1, false, 0) {
		t.Fatal("handshake ACK must not be analyzed")
	}
	if !analyze(e, key, isn+1, false, 1460) {
		t.Fatal("first payload segment should be analyzed")
	}
	if analyze(e, key, isn+1, false, 1460) {
		t.Fatal("retransmitted first payload must not be analyzed again")
	}
	if analyze(e, key, isn+1+1460, false, 1460) {
		t.Fatal("later segments must not be analyzed")
	}
}

func TestTCPFlowOutOfOrder(t *testing.T) {
	e := NewEngine()
	key := testFlowKey()
	const isn uint32 = 2000

	if analyze(e, key, isn, true, 0) {
		t.Fatal("SYN must not be analyzed")
	}
	if analyze(e, key, isn+1+1460, false, 1460) {
		t.Fatal("out-of-order later segment must not be analyzed")
	}
	if !analyze(e, key, isn+1, false, 1460) {
		t.Fatal("expected first segment should still be analyzed")
	}
}

func TestTCPFlowWithoutSYNIsSkipped(t *testing.T) {
	e := NewEngine()
	key := testFlowKey()
	const seq uint32 = 9000

	// 防火墙中途启用：没有见过 SYN，不能把当前 payload 当首包分析
	if analyze(e, key, seq, false, 1460) {
		t.Fatal("flow without observed SYN must be skipped")
	}
	if analyze(e, key, seq+1460, false, 1460) {
		t.Fatal("subsequent packets of untracked flow must be skipped")
	}
}

func TestTCPFlowFastOpen(t *testing.T) {
	e := NewEngine()
	key := testFlowKey()
	const isn uint32 = 3000

	if !analyze(e, key, isn, true, 100) {
		t.Fatal("SYN with payload (TCP Fast Open) should be analyzed")
	}
	if analyze(e, key, isn+1, false, 100) {
		t.Fatal("TFO follow-up packet must not be analyzed again")
	}
}

func TestTCPFlowReuseAfterClose(t *testing.T) {
	e := NewEngine()
	key := testFlowKey()

	// 第一条连接
	if analyze(e, key, 1000, true, 0) {
		t.Fatal("SYN must not be analyzed")
	}
	if !analyze(e, key, 1001, false, 100) {
		t.Fatal("first connection payload should be analyzed")
	}

	// 同一 4 元组被新连接复用
	if analyze(e, key, 5000, true, 0) {
		t.Fatal("SYN must not be analyzed")
	}
	if !analyze(e, key, 5001, false, 100) {
		t.Fatal("payload of reused connection should be analyzed")
	}
}

func TestTCPFlowBlockedPersists(t *testing.T) {
	e := NewEngine()
	key := testFlowKey()
	const isn uint32 = 1000

	if analyze(e, key, isn, true, 0) {
		t.Fatal("SYN must not be analyzed")
	}
	do, blocked := e.tcpFlowDecision(key, isn+1, false, 100)
	if !do || blocked {
		t.Fatal("first payload should be analyzed")
	}

	e.markFlowBlocked(key)

	// 首包重传也必须被丢弃
	do, blocked = e.tcpFlowDecision(key, isn+1, false, 100)
	if do || !blocked {
		t.Fatal("retransmitted first payload of blocked flow must be dropped")
	}
	// 后续包也丢弃
	do, blocked = e.tcpFlowDecision(key, isn+1+100, false, 100)
	if do || !blocked {
		t.Fatal("subsequent packets of blocked flow must be dropped")
	}

	// 同 4 元组的新连接（新 SYN）应解除封锁
	if analyze(e, key, 9000, true, 0) {
		t.Fatal("SYN must not be analyzed")
	}
	do, blocked = e.tcpFlowDecision(key, 9001, false, 100)
	if !do || blocked {
		t.Fatal("new connection after port reuse should be analyzed again")
	}
}
