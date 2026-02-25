package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	start24 = 0x24 // '$'
	start28 = 0x28 // '('
	end29   = 0x29 // ')'
)

func main() {
	addr := ":9000" // change if needed
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen error: %v", err)
	}
	log.Printf("JT701D server listening on %s", addr)

	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("accept error: %v", err)
			continue
		}
		go handleConn(c)
	}
}

func handleConn(c net.Conn) {
	defer c.Close()
	remote := c.RemoteAddr().String()
	log.Printf("[%s] connected", remote)

	reader := bufio.NewReader(c)
	var buf []byte

	tmp := make([]byte, 4096)
	for {
		n, err := reader.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)

			for {
				pkt, rest, ok := nextPacket(buf)
				if !ok {
					break
				}
				buf = rest
				if err := processPacket(c, pkt); err != nil {
					log.Printf("[%s] process error: %v", remote, err)
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				log.Printf("[%s] disconnected", remote)
			} else {
				log.Printf("[%s] read error: %v", remote, err)
			}
			return
		}
	}
}

// nextPacket extracts ONE full packet from the sticky stream.
// For 0x24 packets: total = 10 + dataLen where dataLen is at bytes [8:10] big-endian. 0
// For 0x28 packets: ends at ')'. 1
func nextPacket(buf []byte) ([]byte, []byte, bool) {
	i := indexOfStart(buf)
	if i == -1 {
		return nil, buf, false
	}
	if i > 0 {
		buf = buf[i:]
	}
	if len(buf) == 0 {
		return nil, buf, false
	}

	switch buf[0] {
	case start24:
		if len(buf) < 10 {
			return nil, buf, false
		}

		dataLen := int(binary.BigEndian.Uint16(buf[8:10]))
		total := 10 + dataLen

		if dataLen < 0 || total <= 0 {
			return nil, buf[1:], true
		}
		if len(buf) < total {
			return nil, buf, false
		}

		return buf[:total], buf[total:], true

	case start28:
		j := bytes.IndexByte(buf, end29)
		if j == -1 {
			return nil, buf, false
		}
		return buf[:j+1], buf[j+1:], true

	default:
		return nil, buf[1:], true
	}
}

func indexOfStart(buf []byte) int {
	for i, b := range buf {
		if b == start24 || b == start28 {
			return i
		}
	}
	return -1
}

func processPacket(c net.Conn, pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	switch pkt[0] {
	case start24:
		return handle24(c, pkt)
	case start28:
		return handle28(c, pkt)
	default:
		return nil
	}
}

// 0x24 Position/Alert (binary)
// Integration guide says: decide ACK by Protocol Version field; for JT701D (=19) send (P69,0,SNdec). 2
func handle24(c net.Conn, pkt []byte) error {
	if len(pkt) < 11 {
		return fmt.Errorf("0x24 too short: %d", len(pkt))
	}

	deviceIDHex := pkt[1:7]
	protocolVersion := int(pkt[6])

	// SN for 0x24 is last byte in the packet; ACK uses decimal. 3
	snHex := pkt[len(pkt)-1]
	snDec := int(snHex)

	log.Printf("0x24 recv | deviceID(hex)=%X protocolVersion=%d dataLen=%d SN(hex)=0x%02X SN(dec)=%d",
		deviceIDHex,
		protocolVersion,
		int(binary.BigEndian.Uint16(pkt[8:10])),
		snHex,
		snDec,
	)

	// JT701D Protocol Version = 19 => send universal ACK P69. 4
	if protocolVersion == 19 {
		ack := fmt.Sprintf("(P69,0,%d)", snDec)
		_, _ = c.Write([]byte(ack))
		log.Printf("0x24 ACK -> %s", ack)
	}

	return nil
}

// 0x28..0x29 ASCII packets: P45, WLNET, P52, P22, heartbeat, etc. 5
func handle28(c net.Conn, pkt []byte) error {
	// WLNET needs escape restoration on byte stream. 6
	unescaped := restoreWLNETEscapes(pkt)
	ascii := strings.TrimSpace(string(unescaped))

	log.Printf("ASCII recv -> %q", ascii)

	switch {
	case strings.Contains(ascii, ",P45,"):
		return handleP45(c, ascii)

	case strings.Contains(ascii, "WLNET"):
		return handleWLNET(c, ascii, unescaped)

	case strings.Contains(ascii, ",P52,2"):
		return handleP52(c, ascii)

	case strings.Contains(ascii, ",P22,2"):
		return handleP22(c)

	case strings.Contains(ascii, "@JT"):
		// heartbeat: no ACK required. 7
		return nil
	}

	return nil
}

// P45: JT701D ACK is P69 with SN after the 16th comma. 8
func handleP45(c net.Conn, ascii string) error {
	fields := splitJTFields(ascii)

	if len(fields) <= 16 {
		log.Printf("P45: not enough fields to get SN after 16th comma")
		return nil
	}

	sn, err := strconv.Atoi(fields[16])
	if err != nil {
		log.Printf("P45: invalid SN field %q", fields[16])
		return nil
	}

	ack := fmt.Sprintf("(P69,0,%d)", sn)
	_, _ = c.Write([]byte(ack))
	log.Printf("P45 ACK -> %s", ack)
	return nil
}

// WLNET: guide says peripheral data also requires P69 ACK and escape restore. 9
// NOTE: SN extraction for WLNET varies; the guide shows examples mapping a peripheral SN byte to decimal (e.g. A4 -> 164). 10
// Here we do a safe heuristic: try last numeric field; if not, we log and skip ACK (you can customize once you confirm SN placement).
func handleWLNET(c net.Conn, ascii string, raw []byte) error {
	// Try last decimal field
	fields := splitJTFields(ascii)
	if len(fields) > 0 {
		last := fields[len(fields)-1]
		if n, err := strconv.Atoi(last); err == nil {
			ack := fmt.Sprintf("(P69,0,%d)", n)
			_, _ = c.Write([]byte(ack))
			log.Printf("WLNET ACK (last-field) -> %s", ack)
			return nil
		}
	}

	log.Printf("WLNET received; SN not parsed (customize per your JT126/JT709 payload). rawLen=%d", len(raw))
	return nil
}

// P52,2: respond with (P52,2,<dynamicPassword>). 11
func handleP52(c net.Conn, ascii string) error {
	fields := splitJTFields(ascii)
	if len(fields) == 0 {
		return nil
	}
	pass := fields[len(fields)-1]
	ack := fmt.Sprintf("(P52,2,%s)", pass)
	_, _ = c.Write([]byte(ack))
	log.Printf("P52,2 ACK -> %s", ack)
	return nil
}

// P22,2: device requests timing; respond with (P22,DDMMYYHHMMSS) in UTC. 12
func handleP22(c net.Conn) error {
	ts := time.Now().UTC().Format("020106150405") // DDMMYYHHMMSS
	ack := fmt.Sprintf("(P22,%s)", ts)
	_, _ = c.Write([]byte(ack))
	log.Printf("P22 timing -> %s", ack)
	return nil
}

// restoreWLNETEscapes order from guide:
// 3D15->28, 3D14->29, 3D11->2C, and 3D00->3D last. 13
func restoreWLNETEscapes(in []byte) []byte {
	b := append([]byte(nil), in...)
	b = bytesReplaceAll2(b, []byte{0x3D, 0x15}, []byte{0x28})
	b = bytesReplaceAll2(b, []byte{0x3D, 0x14}, []byte{0x29})
	b = bytesReplaceAll2(b, []byte{0x3D, 0x11}, []byte{0x2C})
	b = bytesReplaceAll2(b, []byte{0x3D, 0x00}, []byte{0x3D})
	return b
}

func bytesReplaceAll2(src, old, repl []byte) []byte {
	for {
		i := bytes.Index(src, old)
		if i == -1 {
			return src
		}
		out := make([]byte, 0, len(src)-len(old)+len(repl))
		out = append(out, src[:i]...)
		out = append(out, repl...)
		out = append(out, src[i+len(old):]...)
		src = out
	}
}

func splitJTFields(ascii string) []string {
	s := strings.TrimSpace(ascii)
	s = strings.TrimPrefix(s, "(")
	s = strings.TrimSuffix(s, ")")
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}