package ingress

import "math/bits"

// IsFET 检测 TCP 流的第一个数据包是否为全加密流量（Fully Encrypted Traffic）。
// 算法来自论文 https://gfw.report/publications/usenixsecurity23/ 的 Section 4，
// 由 OpenGFW 项目的 analyzer/tcp/fet.go 移植而来。
//
// 返回 true 当且仅当数据包通过所有五个指标，即判断为 SS/VMess 等全加密代理协议：
//
//	Ex1 – 每字节平均 popcount 在 (3.4, 4.6) 之间（接近随机分布）
//	Ex2 – 前六字节不全为可打印 ASCII（否则排除）
//	Ex3 – 可打印 ASCII 字节比例 ≤ 0.5（否则排除）
//	Ex4 – 最长连续可打印 ASCII 段 ≤ 20（否则排除）
//	Ex5 – 不以 TLS/HTTP 头部开头（否则排除）
func IsFET(data []byte) bool {
	// 过短的首包不足以稳定判断随机性，且可能绕过 TLS 头识别导致误判。
	if len(data) < 16 {
		return false
	}
	ex1, ex2, ex3, ex4 := analyzeBytes(data)
	ex5 := isTLSorHTTP(data)
	exempt := (ex1 <= 3.4 || ex1 >= 4.6) || ex2 || ex3 > 0.5 || ex4 > 20 || ex5
	return !exempt
}

// analyzeBytes 在一次遍历中计算 ex1–ex4 四个指标。
func analyzeBytes(data []byte) (ex1 float32, ex2 bool, ex3 float32, ex4 int) {
	if len(data) == 0 {
		return
	}
	totalPop := 0
	printableCount := 0
	maxRun := 0
	currentRun := 0
	firstSixPrintable := true
	for i, b := range data {
		totalPop += bits.OnesCount8(b)
		if b >= 0x20 && b <= 0x7e {
			printableCount++
			currentRun++
		} else {
			if currentRun > maxRun {
				maxRun = currentRun
			}
			currentRun = 0
			if i < 6 {
				firstSixPrintable = false
			}
		}
	}
	if currentRun > maxRun {
		maxRun = currentRun
	}
	n := float32(len(data))
	ex1 = float32(totalPop) / n
	ex2 = len(data) >= 6 && firstSixPrintable
	ex3 = float32(printableCount) / n
	ex4 = maxRun
	return
}

// isTLSorHTTP 检测数据是否以 TLS 记录头或 HTTP 方法关键字开头（Ex5 指标）。
func isTLSorHTTP(data []byte) bool {
	if len(data) < 3 {
		return false
	}
	// TLS: [\x16-\x17]\x03[\x00-\x09]
	if data[0] >= 0x16 && data[0] <= 0x17 &&
		data[1] == 0x03 && data[2] <= 0x09 {
		return true
	}
	// HTTP 请求方法前三字节
	s := string(data[:3])
	return s == "GET" || s == "HEA" || s == "POS" ||
		s == "PUT" || s == "DEL" || s == "CON" ||
		s == "OPT" || s == "TRA" || s == "PAT"
}
