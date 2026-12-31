package flow

// tlsClientHelloSNI 从单包 TLS ClientHello 中解析 SNI。
// 只处理起始于载荷第一个字节的完整 record；分片、ECH 隐藏或截断时返回空。
func tlsClientHelloSNI(b []byte) string {
	if len(b) < 6 || b[0] != 0x16 || b[1] != 0x03 {
		return ""
	}
	recLen := int(b[3])<<8 | int(b[4])
	recEnd := 5 + recLen
	if recEnd > len(b) {
		recEnd = len(b)
	}
	if recEnd < 9 || b[5] != 0x01 {
		return ""
	}
	hsLen := int(b[6])<<16 | int(b[7])<<8 | int(b[8])
	hsEnd := 9 + hsLen
	if hsEnd > recEnd {
		hsEnd = recEnd
	}
	if hsEnd < 9+34 {
		return ""
	}
	p := 9 + 2 + 32
	if p >= len(b) {
		return ""
	}
	sid := int(b[p])
	p += 1 + sid
	if p+2 > hsEnd {
		return ""
	}
	cs := int(b[p])<<8 | int(b[p+1])
	p += 2 + cs
	if p+1 > hsEnd {
		return ""
	}
	cm := int(b[p])
	p += 1 + cm
	if p+2 > hsEnd {
		return ""
	}
	extLen := int(b[p])<<8 | int(b[p+1])
	p += 2
	extEnd := p + extLen
	if extEnd > hsEnd {
		extEnd = hsEnd
	}
	for p+4 <= extEnd {
		typ := int(b[p])<<8 | int(b[p+1])
		length := int(b[p+2])<<8 | int(b[p+3])
		p += 4
		if p+length > extEnd {
			break
		}
		if typ == 0 {
			q := p
			if q+2 > p+length {
				return ""
			}
			listLen := int(b[q])<<8 | int(b[q+1])
			q += 2
			listEnd := q + listLen
			if listEnd > p+length {
				listEnd = p + length
			}
			for q+3 <= listEnd {
				nameType := b[q]
				nameLen := int(b[q+1])<<8 | int(b[q+2])
				q += 3
				if q+nameLen > listEnd {
					break
				}
				if nameType == 0 && nameLen > 0 && nameLen <= 255 {
					host := string(b[q : q+nameLen])
					if validSNIHost(host) {
						return host
					}
				}
				q += nameLen
			}
		}
		p += length
	}
	return ""
}

func validSNIHost(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return true
}
