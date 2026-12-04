package firewall

import (
	"bytes"
	"fmt"
	"net"
	"sort"
	"strings"
)

// GeoIPMatcher 用二分搜索对 IPv4/IPv6 地址做 GeoIP 匹配。
// 算法移植自 OpenGFW ruleset/builtins/geo/matchers_v2geo.go。
type GeoIPMatcher struct {
	N4 []*net.IPNet // 已按 IP 字节排序的 IPv4 网段
	N6 []*net.IPNet // 已按 IP 字节排序的 IPv6 网段
}

// Contains 判断 IP 是否属于已加载的网段集合。
func (m *GeoIPMatcher) Contains(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		return binarySearchNets(m.N4, ip4)
	}
	return binarySearchNets(m.N6, ip)
}

func binarySearchNets(nets []*net.IPNet, ip net.IP) bool {
	left, right := 0, len(nets)-1
	for left <= right {
		mid := (left + right) / 2
		if nets[mid].Contains(ip) {
			return true
		} else if bytes.Compare(nets[mid].IP, ip) < 0 {
			left = mid + 1
		} else {
			right = mid - 1
		}
	}
	return false
}

// ---- v2ray geoip.dat 格式（手写 wire 解析，零外部依赖）----
//   GeoIPList { repeated GeoIP entry = 1 }
//   GeoIP     { string country_code = 1; repeated CIDR cidr = 2 }
//   CIDR      { bytes ip = 1; uint32 prefix = 2 }

type cidrEntry struct {
	IP     []byte
	Prefix uint32
}

type geoIPEntry struct {
	CountryCode string
	Cidr        []*cidrEntry
}

type geoIPList struct {
	Entry []*geoIPEntry
}

// LoadGeoIPFromBytes 解析 v2ray/sing-box 格式的 GeoIP .dat 文件内容，
// 返回指定国家代码（例如 "cn"）对应的 GeoIPMatcher。
func LoadGeoIPFromBytes(data []byte, countryCode string) (*GeoIPMatcher, error) {
	list, err := unmarshalGeoIPList(data)
	if err != nil {
		return nil, fmt.Errorf("解析 GeoIP 数据失败: %w", err)
	}
	code := strings.ToLower(countryCode)
	for _, entry := range list.Entry {
		if strings.ToLower(entry.CountryCode) == code {
			return buildMatcher(entry)
		}
	}
	return nil, fmt.Errorf("GeoIP 数据中未找到国家代码: %s", countryCode)
}

func buildMatcher(entry *geoIPEntry) (*GeoIPMatcher, error) {
	n4 := make([]*net.IPNet, 0)
	n6 := make([]*net.IPNet, 0)
	for _, cidr := range entry.Cidr {
		switch len(cidr.IP) {
		case 4:
			n4 = append(n4, &net.IPNet{
				IP:   cidr.IP,
				Mask: net.CIDRMask(int(cidr.Prefix), 32),
			})
		case 16:
			n6 = append(n6, &net.IPNet{
				IP:   cidr.IP,
				Mask: net.CIDRMask(int(cidr.Prefix), 128),
			})
		default:
			return nil, fmt.Errorf("无效 IP 长度: %d", len(cidr.IP))
		}
	}
	sort.Slice(n4, func(i, j int) bool { return bytes.Compare(n4[i].IP, n4[j].IP) < 0 })
	sort.Slice(n6, func(i, j int) bool { return bytes.Compare(n6[i].IP, n6[j].IP) < 0 })
	return &GeoIPMatcher{N4: n4, N6: n6}, nil
}

func unmarshalGeoIPList(data []byte) (*geoIPList, error) {
	list := &geoIPList{}
	r := &wireReader{buf: data}
	for r.remaining() > 0 {
		fieldNum, wireType, err := r.readTag()
		if err != nil {
			return nil, err
		}
		if fieldNum == 1 && wireType == 2 {
			msgBytes, err := r.readBytes()
			if err != nil {
				return nil, err
			}
			entry, err := unmarshalGeoIPEntry(msgBytes)
			if err != nil {
				return nil, err
			}
			list.Entry = append(list.Entry, entry)
		} else if err := r.skip(wireType); err != nil {
			return nil, err
		}
	}
	return list, nil
}

func unmarshalGeoIPEntry(data []byte) (*geoIPEntry, error) {
	entry := &geoIPEntry{}
	r := &wireReader{buf: data}
	for r.remaining() > 0 {
		fieldNum, wireType, err := r.readTag()
		if err != nil {
			return nil, err
		}
		switch {
		case fieldNum == 1 && wireType == 2: // country_code
			b, err := r.readBytes()
			if err != nil {
				return nil, err
			}
			entry.CountryCode = string(b)
		case fieldNum == 2 && wireType == 2: // cidr
			b, err := r.readBytes()
			if err != nil {
				return nil, err
			}
			cidr, err := unmarshalCIDR(b)
			if err != nil {
				return nil, err
			}
			entry.Cidr = append(entry.Cidr, cidr)
		default:
			if err := r.skip(wireType); err != nil {
				return nil, err
			}
		}
	}
	return entry, nil
}

func unmarshalCIDR(data []byte) (*cidrEntry, error) {
	c := &cidrEntry{}
	r := &wireReader{buf: data}
	for r.remaining() > 0 {
		fieldNum, wireType, err := r.readTag()
		if err != nil {
			return nil, err
		}
		switch {
		case fieldNum == 1 && wireType == 2: // ip
			b, err := r.readBytes()
			if err != nil {
				return nil, err
			}
			c.IP = make([]byte, len(b))
			copy(c.IP, b)
		case fieldNum == 2 && wireType == 0: // prefix
			v, err := r.readVarint()
			if err != nil {
				return nil, err
			}
			c.Prefix = uint32(v)
		default:
			if err := r.skip(wireType); err != nil {
				return nil, err
			}
		}
	}
	return c, nil
}

// wireReader 是最小化的 protobuf wire 格式读取器。
type wireReader struct {
	buf []byte
	pos int
}

func (r *wireReader) remaining() int { return len(r.buf) - r.pos }

func (r *wireReader) readVarint() (uint64, error) {
	var v uint64
	for shift := uint(0); ; shift += 7 {
		if r.pos >= len(r.buf) {
			return 0, fmt.Errorf("wire: unexpected EOF reading varint")
		}
		b := r.buf[r.pos]
		r.pos++
		v |= uint64(b&0x7F) << shift
		if b < 0x80 {
			return v, nil
		}
		if shift >= 63 {
			return 0, fmt.Errorf("wire: varint overflow")
		}
	}
}

func (r *wireReader) readTag() (fieldNum uint32, wireType uint8, err error) {
	v, err := r.readVarint()
	if err != nil {
		return 0, 0, err
	}
	return uint32(v >> 3), uint8(v & 0x7), nil
}

func (r *wireReader) readBytes() ([]byte, error) {
	length, err := r.readVarint()
	if err != nil {
		return nil, err
	}
	end := r.pos + int(length)
	if end > len(r.buf) {
		return nil, fmt.Errorf("wire: unexpected EOF reading bytes (need %d, have %d)", length, len(r.buf)-r.pos)
	}
	b := r.buf[r.pos:end]
	r.pos = end
	return b, nil
}

func (r *wireReader) skip(wireType uint8) error {
	switch wireType {
	case 0: // varint
		_, err := r.readVarint()
		return err
	case 1: // 64-bit
		if r.pos+8 > len(r.buf) {
			return fmt.Errorf("wire: unexpected EOF skipping 64-bit")
		}
		r.pos += 8
	case 2: // length-delimited
		_, err := r.readBytes()
		return err
	case 5: // 32-bit
		if r.pos+4 > len(r.buf) {
			return fmt.Errorf("wire: unexpected EOF skipping 32-bit")
		}
		r.pos += 4
	default:
		return fmt.Errorf("wire: unknown wire type %d", wireType)
	}
	return nil
}
