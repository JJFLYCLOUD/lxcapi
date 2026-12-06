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

// isSocks4Request 验证完整的 SOCKS4/4a 请求：
//
//	VN(1) CD(1) DSTPORT(2) DSTIP(4) USERID(\x00) [SOCKS4a HOSTNAME(\x00)]
//
// 客户端发送请求后会等待服务端响应，因此首包内不应有额外数据。
// USERID/HOSTNAME 必须是可打印 ASCII，降低二进制协议误判。
func isSocks4Request(data []byte) bool {
	if len(data) < 9 {
		return false
	}
	// VN=0x04, CD=CONNECT(0x01) or BIND(0x02)
	if data[0] != 0x04 {
		return false
	}
	if data[1] != 0x01 && data[1] != 0x02 {
		return false
	}
	port := int(data[2])<<8 | int(data[3])
	if port == 0 {
		return false
	}

	// USERID：以 NUL 结尾，内容为可打印 ASCII（允许空串）
	i := 8
	for i < len(data) && data[i] != 0x00 {
		if data[i] < 0x20 || data[i] > 0x7e {
			return false
		}
		i++
	}
	if i >= len(data) {
		return false // 缺少 NUL 终止符
	}
	i++

	// SOCKS4a：DSTIP = 0.0.0.x（x != 0）时需要域名
	dstIP := data[4:8]
	isSocks4a := dstIP[0] == 0 && dstIP[1] == 0 && dstIP[2] == 0 && dstIP[3] != 0
	if isSocks4a {
		start := i
		for i < len(data) && data[i] != 0x00 {
			if data[i] < 0x20 || data[i] > 0x7e {
				return false
			}
			i++
		}
		if i >= len(data) || i == start {
			return false // 域名缺失或未终止
		}
		i++
	}

	// 请求必须正好在首包结束（客户端此时在等待 SOCKS 响应）
	return i == len(data)
}

// isSocks5Greeting 验证 SOCKS5 客户端问候消息：
//
//	VER(1=0x05) NMETHODS(1) METHODS(NMETHODS bytes)
//
// 要求长度精确匹配、方法字节均合法且至少提供 no-auth / username-password
// 之一。若首包在问候后还携带了完整的 CONNECT 请求（少见的 pipelining），
// 也会做完整校验。相比旧实现，随机二进制数据更难命中。
func isSocks5Greeting(data []byte) bool {
	if len(data) < 3 {
		return false
	}
	if data[0] != 0x05 {
		return false
	}
	nMethods := int(data[1])
	if nMethods < 1 || nMethods > 8 {
		return false
	}
	end := 2 + nMethods
	if len(data) < end {
		return false
	}

	hasStandardAuth := false
	for _, m := range data[2:end] {
		switch m {
		case 0x00, 0x01, 0x02, 0x03:
			if m == 0x00 || m == 0x02 {
				hasStandardAuth = true
			}
		default:
			return false
		}
	}
	if !hasStandardAuth {
		return false
	}
	if len(data) == end {
		return true
	}
	// 兼容 greeting 后紧跟 CONNECT 请求的非标准客户端
	return isSocks5ConnectRequest(data[end:])
}

// isSocks5ConnectRequest 校验完整 SOCKS5 请求头与地址，且长度必须精确匹配。
func isSocks5ConnectRequest(p []byte) bool {
	if len(p) < 4 {
		return false
	}
	if p[0] != 0x05 { // VER
		return false
	}
	if p[1] != 0x01 && p[1] != 0x02 && p[1] != 0x03 { // CMD: CONNECT/BIND/UDP ASSOCIATE
		return false
	}
	if p[2] != 0x00 { // RSV
		return false
	}

	var need int
	var host []byte
	switch p[3] { // ATYP
	case 0x01: // IPv4
		need = 4 + 4 + 2
	case 0x04: // IPv6
		need = 4 + 16 + 2
	case 0x03: // domain
		if len(p) < 5 {
			return false
		}
		hostLen := int(p[4])
		if hostLen == 0 {
			return false
		}
		need = 4 + 1 + hostLen + 2
		if len(p) >= 5+hostLen {
			host = p[5 : 5+hostLen]
		}
	default:
		return false
	}
	if len(p) != need {
		return false
	}
	for _, b := range host {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	port := int(p[len(p)-2])<<8 | int(p[len(p)-1])
	return port != 0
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
