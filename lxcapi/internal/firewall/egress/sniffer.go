// Package egress 实现容器出站流量的透明代理。
// 通过 TPROXY 拦截出站 TCP/UDP，嗅探 TLS SNI 和 HTTP Host，
// 再按 DomainRoute 规则选择 IP 族和出站网卡。
package egress

import (
	"bufio"
	"encoding/binary"
	"io"
	"strings"
)

// SniffResult 保存从流量中嗅探到的域名/主机信息。
type SniffResult struct {
	Domain   string // 嗅探到的域名，空表示未识别
	Protocol string // "tls" / "http" / "unknown"
}

// SniffTLSSNI 从 TLS ClientHello 中提取 SNI。
// data 应为 TCP payload 的首字节起始片段（≥5字节）。
// 返回空字符串表示解析失败或无 SNI。
func SniffTLSSNI(data []byte) string {
	if len(data) < 5 {
		return ""
	}
	// TLS record header: type(1) version(2) length(2)
	if data[0] != 0x16 { // ContentType: handshake
		return ""
	}
	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if len(data) < 5+recordLen {
		return ""
	}
	hs := data[5:]
	if len(hs) < 4 {
		return ""
	}
	// HandshakeType: 1 = ClientHello
	if hs[0] != 0x01 {
		return ""
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+hsLen {
		return ""
	}
	body := hs[4 : 4+hsLen]
	// legacy_version(2) + random(32) + session_id_len(1) + ...
	offset := 2 + 32
	if len(body) < offset+1 {
		return ""
	}
	sessionIDLen := int(body[offset])
	offset += 1 + sessionIDLen
	if len(body) < offset+2 {
		return ""
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(body[offset:]))
	offset += 2 + cipherSuitesLen
	if len(body) < offset+1 {
		return ""
	}
	compressionLen := int(body[offset])
	offset += 1 + compressionLen
	if len(body) < offset+2 {
		return ""
	}
	extLen := int(binary.BigEndian.Uint16(body[offset:]))
	offset += 2
	extEnd := offset + extLen
	if len(body) < extEnd {
		return ""
	}
	// 遍历扩展
	for offset+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[offset:])
		extDataLen := int(binary.BigEndian.Uint16(body[offset+2:]))
		offset += 4
		if offset+extDataLen > extEnd {
			break
		}
		if extType == 0x0000 { // server_name
			extData := body[offset : offset+extDataLen]
			if len(extData) < 5 {
				break
			}
			// server_name_list_len(2) + name_type(1) + name_len(2) + name
			nameLen := int(binary.BigEndian.Uint16(extData[3:]))
			if len(extData) < 5+nameLen {
				break
			}
			return string(extData[5 : 5+nameLen])
		}
		offset += extDataLen
	}
	return ""
}

// SniffHTTPHost 从 HTTP 请求中提取 Host 头部值。
// data 是 TCP payload；返回空字符串表示解析失败或非 HTTP。
func SniffHTTPHost(data []byte) string {
	s := string(data)
	if !isHTTPRequest(s) {
		return ""
	}
	reader := bufio.NewReader(strings.NewReader(s))
	// 跳过请求行
	if _, err := reader.ReadString('\n'); err != nil {
		return ""
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if idx := strings.IndexByte(line, ':'); idx > 0 {
			key := strings.TrimSpace(line[:idx])
			val := strings.TrimSpace(line[idx+1:])
			if strings.EqualFold(key, "Host") {
				// 去掉端口
				if colon := strings.LastIndexByte(val, ':'); colon > 0 {
					// 仅当不是 IPv6 才去掉端口
					if !strings.ContainsRune(val, '[') {
						val = val[:colon]
					}
				}
				return val
			}
		}
		if err == io.EOF {
			break
		}
	}
	return ""
}

// Sniff 对 TCP payload 嗅探域名，依次尝试 TLS SNI、HTTP Host。
func Sniff(payload []byte) SniffResult {
	if sni := SniffTLSSNI(payload); sni != "" {
		return SniffResult{Domain: sni, Protocol: "tls"}
	}
	if host := SniffHTTPHost(payload); host != "" {
		return SniffResult{Domain: host, Protocol: "http"}
	}
	return SniffResult{Protocol: "unknown"}
}

func isHTTPRequest(s string) bool {
	methods := []string{"GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "OPTIONS ", "CONNECT ", "TRACE ", "PATCH "}
	for _, m := range methods {
		if strings.HasPrefix(s, m) {
			return true
		}
	}
	return false
}
