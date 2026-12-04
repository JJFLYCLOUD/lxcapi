package ingress

// IsSOCKSProxy 检测 TCP 流的第一个数据包是否为 SOCKS4/4a/5 代理协议握手。
// 仅检测客户端发向代理服务器的第一条消息（CONNECT/BIND 请求）。
func IsSOCKSProxy(data []byte) bool {
	if len(data) < 3 {
		return false
	}
	switch data[0] {
	case 0x04: // SOCKS4 / SOCKS4a
		return isSocks4Request(data)
	case 0x05: // SOCKS5
		return isSocks5Greeting(data)
	}
	return false
}

// isSocks4Request 验证 SOCKS4/4a CONNECT 请求格式：
//   VN(1) CD(1) DSTPORT(2) DSTIP(4) USERID(var \x00)
//   SOCKS4a: DSTIP=0.0.0.X 后附域名 \x00
func isSocks4Request(data []byte) bool {
	if len(data) < 9 {
		return false
	}
	// VN=0x04, CD=CONNECT(0x01) or BIND(0x02)
	if data[0] != 0x04 {
		return false
	}
	cd := data[1]
	if cd != 0x01 && cd != 0x02 {
		return false
	}
	port := int(data[2])<<8 | int(data[3])
	if port == 0 {
		return false
	}
	// 至少要有一个 NULL 终止的 USERID
	nullAt := -1
	for i := 8; i < len(data); i++ {
		if data[i] == 0x00 {
			nullAt = i
			break
		}
	}
	return nullAt >= 8
}

// isSocks5Greeting 验证 SOCKS5 客户端问候消息：
//   VER(1=0x05) NMETHODS(1) METHODS(NMETHODS bytes)
func isSocks5Greeting(data []byte) bool {
	if len(data) < 3 {
		return false
	}
	if data[0] != 0x05 {
		return false
	}
	nMethods := int(data[1])
	if nMethods == 0 || nMethods > 255 {
		return false
	}
	// 数据应包含 2 + nMethods 字节
	if len(data) < 2+nMethods {
		return false
	}
	// METHODS 中至少有一个合法值（0x00=无需认证, 0x02=用户名密码, 0xFF=无可接受方法）
	for i := 2; i < 2+nMethods; i++ {
		m := data[i]
		if m == 0x00 || m == 0x01 || m == 0x02 || m == 0x03 || m == 0xFF {
			return true
		}
	}
	return false
}

// IsHTTPProxy 检测 TCP 流的第一个数据包是否为 HTTP CONNECT 代理请求或
// 携带 Proxy-Connection 头的 HTTP 代理请求。
func IsHTTPProxy(data []byte) bool {
	if len(data) < 10 {
		return false
	}
	// CONNECT 方法（HTTPS 代理隧道）
	if len(data) >= 8 && string(data[:8]) == "CONNECT " {
		return true
	}
	// 其他 HTTP 方法 + Proxy-Connection 或 Proxy-Authorization 头
	method := extractHTTPMethod(data)
	if method == "" {
		return false
	}
	s := string(data)
	return contains(s, "Proxy-Connection:") ||
		contains(s, "proxy-connection:") ||
		contains(s, "Proxy-Authorization:") ||
		contains(s, "proxy-authorization:")
}

func extractHTTPMethod(data []byte) string {
	methods := []string{"GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "OPTIONS ", "TRACE ", "PATCH "}
	s := string(data)
	for _, m := range methods {
		if len(s) >= len(m) && s[:len(m)] == m {
			return m
		}
	}
	return ""
}

func contains(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
