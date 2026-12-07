package ingress

import "testing"

func TestFETShortPayloadIgnored(t *testing.T) {
	for _, data := range [][]byte{
		nil,
		{0x17},
		{0x17, 0x03},
		{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
			0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f},
	} {
		if IsFET(data) {
			t.Fatalf("short payload must not be treated as FET: %x", data)
		}
	}
}

func TestFETCleanWindow(t *testing.T) {
	e := NewEngine()
	port := 443

	for i := 0; i < fetAnalyzeFlows-1; i++ {
		block, allow := e.recordFETFlow(port, false)
		if block || allow {
			t.Fatalf("flow %d decided too early: block=%v allow=%v", i+1, block, allow)
		}
	}
	block, allow := e.recordFETFlow(port, false)
	if block || !allow {
		t.Fatalf("clean window should whitelist: block=%v allow=%v", block, allow)
	}
	if _, ok := e.portStats[port]; ok {
		t.Fatal("port stats should reset after decision")
	}
}

func TestFETTwoHitsBlock(t *testing.T) {
	e := NewEngine()
	port := 8443

	block, allow := e.recordFETFlow(port, true)
	if block || allow {
		t.Fatalf("first FET hit must not decide: block=%v allow=%v", block, allow)
	}
	block, allow = e.recordFETFlow(port, true)
	if !block || allow {
		t.Fatalf("second FET hit should block: block=%v allow=%v", block, allow)
	}
}

func TestFETOneHitResetsWindow(t *testing.T) {
	e := NewEngine()
	port := 9000

	// 一条 FET + 四条干净 → 窗口结束，命中 1 次，应重置而不是白名单。
	if block, allow := e.recordFETFlow(port, true); block || allow {
		t.Fatalf("first hit must not decide: block=%v allow=%v", block, allow)
	}
	for i := 0; i < fetAnalyzeFlows-1; i++ {
		if block, allow := e.recordFETFlow(port, false); block || allow {
			t.Fatalf("one-hit window must not decide: block=%v allow=%v", block, allow)
		}
	}

	st := e.portStats[port]
	if st == nil {
		t.Fatal("stats should remain after one-hit reset")
	}
	if st.analyzed != 0 || st.fetHits != 0 {
		t.Fatalf("stats not reset: %+v", st)
	}

	// 下一轮 5 条干净 → 白名单。
	for i := 0; i < fetAnalyzeFlows-1; i++ {
		if _, allow := e.recordFETFlow(port, false); allow {
			t.Fatal("should not whitelist before window completes")
		}
	}
	block, allow := e.recordFETFlow(port, false)
	if block || !allow {
		t.Fatalf("next clean window should whitelist: block=%v allow=%v", block, allow)
	}
}
