#!/usr/bin/env python3
"""
TraceAOSP Host-Side Offline PCAP (Linux SLL linktype 113) + gQUIC Q043 + RFC 7541 HPACK Helper.

Pure Python 3 standard library (zero required pip packages; uses `cryptography` automatically
for faster AES-GCM when installed, falling back seamlessly to built-in pure-Python AES-128-GCM).

Why this tool exists:
  - TraceAOSP's AF_PACKET capture writes standard libpcap files with LINKTYPE_LINUX_SLL (113,
    16-byte Linux cooked header) rather than Ethernet (1).
  - Apps using stripped bundled BoringSSL / gQUIC bypass system BoringSSL `tls_flows.jsonl`.
    Pair `net_pcap_start(save_pcap=true, save_jsonl=false)` with a native hook on the app's
    stripped `CryptoUtils::DeriveKeys` (located via `static_so_inspect(action='tls_signatures')`),
    pull artifacts to the current working directory via `emulator_pull_artifacts(session_logs=true)`,
    and run this script locally on the host.

Usage:
  python3 scripts/decrypt_pcap_quic.py inspect-sll <capture.pcap> [--json]
  python3 scripts/decrypt_pcap_quic.py decode-hpack <hex_bytes>
  python3 scripts/decrypt_pcap_quic.py decrypt-gquic <capture.pcap> --hooks <native_trace.jsonl> [--out flows.jsonl]
"""

import argparse
import collections
import gzip
import hashlib
import hmac
import json
import socket
import struct
import sys
import zlib
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CRYPTO_AESGCM  # type: ignore
except Exception:
    _CRYPTO_AESGCM = None


# ======================== 1. PCAP Reader (Linux SLL 113 / Ethernet / Raw IP) ========================

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276


def iter_pcap_packets(pcap_path: Path) -> Iterator[Dict[str, Any]]:
    """Stream packets from a standard libpcap file (LINKTYPE_LINUX_SLL=113, Ethernet=1, Raw=101).

    Yields dicts with:
      ts_us, dir ('out'|'in'|'unknown'), eth_proto, l4 ('tcp'|'udp'|'other'),
      src_ip, dst_ip, src_port, dst_port, payload (bytes), raw_len, linktype.
    """
    with open(pcap_path, "rb") as fh:
        ghdr = fh.read(24)
        if len(ghdr) < 24:
            return
        magic = ghdr[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian = "<"
            nano = False
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian = ">"
            nano = False
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian = "<"
            nano = True
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian = ">"
            nano = True
        else:
            raise ValueError(f"Unsupported pcap magic {magic.hex()} (expected classic libpcap)")

        _maj, _min, _tz, _sig, _snap, linktype = struct.unpack(endian + "HHiiii", ghdr[4:24])
        pkt_hdr_fmt = endian + "IIII"

        idx = 0
        while True:
            ph = fh.read(16)
            if len(ph) < 16:
                break
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(pkt_hdr_fmt, ph)
            frame = fh.read(incl_len)
            if len(frame) < incl_len:
                break
            idx += 1
            ts_us = ts_sec * 1_000_000 + (ts_sub // 1000 if nano else ts_sub)

            direction = "unknown"
            eth_proto = 0
            ip_off = 0
            if linktype == LINKTYPE_LINUX_SLL:
                if len(frame) < 16:
                    continue
                pkt_type = struct.unpack_from(">H", frame, 0)[0]
                eth_proto = struct.unpack_from(">H", frame, 14)[0]
                direction = "out" if pkt_type == 4 else "in"
                ip_off = 16
            elif linktype == LINKTYPE_LINUX_SLL2:
                if len(frame) < 20:
                    continue
                eth_proto = struct.unpack_from(">H", frame, 0)[0]
                pkt_type = frame[10]
                direction = "out" if pkt_type == 4 else "in"
                ip_off = 20
            elif linktype == LINKTYPE_ETHERNET:
                if len(frame) < 14:
                    continue
                eth_proto = struct.unpack_from(">H", frame, 12)[0]
                ip_off = 14
                if eth_proto == 0x8100 and len(frame) >= 18:
                    eth_proto = struct.unpack_from(">H", frame, 16)[0]
                    ip_off = 18
            elif linktype == LINKTYPE_RAW:
                if len(frame) < 1:
                    continue
                ver = frame[0] >> 4
                eth_proto = 0x0800 if ver == 4 else (0x86DD if ver == 6 else 0)
                ip_off = 0
            else:
                continue

            ip_data = frame[ip_off:]
            src_ip = dst_ip = ""
            l4_proto = 0
            l4_off = 0
            if eth_proto == 0x0800 and len(ip_data) >= 20:
                ihl = (ip_data[0] & 0x0F) * 4
                if ihl < 20 or ihl > len(ip_data):
                    continue
                total_len = struct.unpack_from(">H", ip_data, 2)[0]
                if 20 <= total_len <= len(ip_data):
                    ip_data = ip_data[:total_len]
                l4_proto = ip_data[9]
                src_ip = socket.inet_ntop(socket.AF_INET, ip_data[12:16])
                dst_ip = socket.inet_ntop(socket.AF_INET, ip_data[16:20])
                l4_off = ihl
            elif eth_proto == 0x86DD and len(ip_data) >= 40:
                l4_proto = ip_data[6]
                src_ip = socket.inet_ntop(socket.AF_INET6, ip_data[8:24])
                dst_ip = socket.inet_ntop(socket.AF_INET6, ip_data[24:40])
                l4_off = 40
            else:
                continue

            l4 = "other"
            src_port = dst_port = 0
            payload = b""
            if l4_proto == 6 and l4_off + 20 <= len(ip_data):
                l4 = "tcp"
                src_port, dst_port = struct.unpack_from(">HH", ip_data, l4_off)
                doff = ((ip_data[l4_off + 12] >> 4) & 0x0F) * 4
                if l4_off + doff <= len(ip_data):
                    payload = ip_data[l4_off + doff :]
            elif l4_proto == 17 and l4_off + 8 <= len(ip_data):
                l4 = "udp"
                src_port, dst_port, ulen = struct.unpack_from(">HHH", ip_data, l4_off)
                end_off = min(len(ip_data), l4_off + ulen) if ulen >= 8 else len(ip_data)
                payload = ip_data[l4_off + 8 : end_off]

            yield {
                "pkt_id": idx,
                "ts_us": ts_us,
                "dir": direction,
                "linktype": linktype,
                "l4": l4,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "payload": payload,
                "raw_len": orig_len,
            }


# ======================== 2. TLS SNI & gQUIC Handshake Tag Dissectors ========================


def extract_tls_sni(payload: bytes) -> str:
    """Extract SNI hostname from a TLS ClientHello TCP payload."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return ""
    pos = 43
    if pos >= len(payload):
        return ""
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 2 > len(payload):
        return ""
    cs_len = struct.unpack_from(">H", payload, pos)[0]
    pos += 2 + cs_len
    if pos >= len(payload):
        return ""
    cm_len = payload[pos]
    pos += 1 + cm_len
    if pos + 2 > len(payload):
        return ""
    ext_len = struct.unpack_from(">H", payload, pos)[0]
    pos += 2
    end = min(len(payload), pos + ext_len)
    while pos + 4 <= end:
        etype, elen = struct.unpack_from(">HH", payload, pos)
        pos += 4
        if pos + elen > end:
            break
        if etype == 0 and elen >= 5:
            sn_type = payload[pos + 2]
            sn_len = struct.unpack_from(">H", payload, pos + 3)[0]
            if sn_type == 0 and pos + 5 + sn_len <= end:
                return payload[pos + 5 : pos + 5 + sn_len].decode("ascii", errors="ignore")
        pos += elen
    return ""


def parse_gquic_tags(buf: bytes, magic_tag: bytes = b"CHLO") -> Optional[Tuple[bytes, Dict[str, bytes]]]:
    """Locate a gQUIC handshake message (CHLO/SHLO/REJ/SCFG) and return (raw_msg, {tag: value})."""
    idx = buf.find(magic_tag)
    if idx < 0 or idx + 8 > len(buf):
        return None
    num_tags = struct.unpack_from("<H", buf, idx + 4)[0]
    if num_tags == 0 or num_tags > 64:
        return None
    tbl_start = idx + 8
    val_base = tbl_start + num_tags * 8
    if val_base > len(buf):
        return None
    tags: Dict[str, bytes] = {}
    prev_end = 0
    for i in range(num_tags):
        raw_t = buf[tbl_start + i * 8 : tbl_start + i * 8 + 4]
        end_off = struct.unpack_from("<I", buf, tbl_start + i * 8 + 4)[0]
        if end_off < prev_end or val_base + end_off > len(buf):
            return None
        tname = raw_t.rstrip(b"\x00").decode("ascii", errors="replace")
        tags[tname] = buf[val_base + prev_end : val_base + end_off]
        prev_end = end_off
    return buf[idx : val_base + prev_end], tags


def parse_gquic_public_header(payload: bytes) -> Optional[Dict[str, Any]]:
    """Parse legacy Chromium gQUIC Q039..Q043 public header (flags, cid, version, pkt_num, hdr_len)."""
    if len(payload) < 10:
        return None
    flags = payload[0]
    if (flags & 0x80) != 0:
        return None  # IETF Long Header, not legacy gQUIC public header
    has_version = (flags & 0x01) != 0
    has_div_nonce = (flags & 0x04) != 0
    has_cid8 = (flags & 0x08) != 0
    pn_code = (flags >> 4) & 0x03
    pn_len = (1, 2, 4, 6)[pn_code]

    pos = 1
    cid = b""
    if has_cid8:
        if pos + 8 > len(payload):
            return None
        cid = payload[pos : pos + 8]
        pos += 8
    version = ""
    if has_version:
        if pos + 4 > len(payload):
            return None
        v = payload[pos : pos + 4]
        if v[:2] == b"Q0":
            version = v.decode("ascii", errors="ignore")
            pos += 4
        else:
            return None
    div_nonce = b""
    if has_div_nonce:
        if pos + 32 > len(payload):
            return None
        div_nonce = payload[pos : pos + 32]
        pos += 32
    if pos + pn_len > len(payload):
        return None
    pkt_num = int.from_bytes(payload[pos : pos + pn_len], "big")
    pos += pn_len
    return {
        "flags": flags,
        "cid": cid,
        "version": version,
        "div_nonce": div_nonce,
        "pkt_num": pkt_num,
        "pn_len": pn_len,
        "hdr_len": pos,
        "ad": payload[:pos],
        "body": payload[pos:],
    }


# ======================== 3. Pure-Python AES-128-GCM (12/16B tag) + HKDF-SHA256 ========================

_AES_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes128_expand_key(key: bytes) -> List[bytes]:
    assert len(key) == 16
    w = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_AES_SBOX[temp[1]] ^ _AES_RCON[i // 4 - 1],
                    _AES_SBOX[temp[2]], _AES_SBOX[temp[3]], _AES_SBOX[temp[0]]]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [bytes(sum(w[r * 4 : (r + 1) * 4], [])) for r in range(11)]


def _aes128_encrypt_block(rk: List[bytes], block: bytes) -> bytes:
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for rnd in range(1, 11):
        s = [_AES_SBOX[b] for b in s]
        # ShiftRows (column-major)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if rnd < 10:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] = a0 ^ t ^ _xtime(a0 ^ a1)
                s[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                s[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                s[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
        k = rk[rnd]
        s = [s[i] ^ k[i] for i in range(16)]
    return bytes(s)


def _ghash_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ (0xE1 << 120)
        else:
            v >>= 1
    return z


def _ghash(h: int, aad: bytes, ct: bytes) -> bytes:
    y = 0
    for data in (aad, ct):
        for off in range(0, len(data), 16):
            blk = data[off : off + 16]
            if len(blk) < 16:
                blk = blk + b"\x00" * (16 - len(blk))
            y = _ghash_mul(y ^ int.from_bytes(blk, "big"), h)
    len_blk = struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    y = _ghash_mul(y ^ int.from_bytes(len_blk, "big"), h)
    return y.to_bytes(16, "big")


def aes128_gcm_open(key: bytes, nonce: bytes, aad: bytes, ct_with_tag: bytes, tag_len: int = 12) -> Optional[bytes]:
    """Decrypt AES-128-GCM with configurable 12-byte (gQUIC) or 16-byte tag."""
    if len(key) != 16 or len(nonce) != 12 or len(ct_with_tag) < tag_len:
        return None
    if _CRYPTO_AESGCM is not None and tag_len == 16:
        try:
            return _CRYPTO_AESGCM(key).decrypt(nonce, ct_with_tag, aad)
        except Exception:
            return None
    ct = ct_with_tag[:-tag_len]
    tag = ct_with_tag[-tag_len:]
    rk = _aes128_expand_key(key)
    h = int.from_bytes(_aes128_encrypt_block(rk, b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    s_tag = _ghash(h, aad, ct)
    j0_mask = _aes128_encrypt_block(rk, j0)
    full_tag = bytes(a ^ b for a, b in zip(s_tag, j0_mask))
    if not hmac.compare_digest(full_tag[:tag_len], tag):
        return None
    out = bytearray(len(ct))
    ctr = 2
    for off in range(0, len(ct), 16):
        ks = _aes128_encrypt_block(rk, nonce + struct.pack(">I", ctr))
        ctr = (ctr + 1) & 0xFFFFFFFF
        chunk = ct[off : off + 16]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ ks[i]
    return bytes(out)


def aes128_gcm_seal(key: bytes, nonce: bytes, aad: bytes, pt: bytes, tag_len: int = 12) -> bytes:
    """Encrypt AES-128-GCM with configurable 12-byte (gQUIC) or 16-byte tag (used by unit tests)."""
    rk = _aes128_expand_key(key)
    h = int.from_bytes(_aes128_encrypt_block(rk, b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    ct = bytearray(len(pt))
    ctr = 2
    for off in range(0, len(pt), 16):
        ks = _aes128_encrypt_block(rk, nonce + struct.pack(">I", ctr))
        ctr = (ctr + 1) & 0xFFFFFFFF
        chunk = pt[off : off + 16]
        for i, b in enumerate(chunk):
            ct[off + i] = b ^ ks[i]
    ct_b = bytes(ct)
    s_tag = _ghash(h, aad, ct_b)
    j0_mask = _aes128_encrypt_block(rk, j0)
    full_tag = bytes(a ^ b for a, b in zip(s_tag, j0_mask))
    return ct_b + full_tag[:tag_len]


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def derive_gquic_keys(
    premaster: bytes,
    client_nonce: bytes,
    server_nonce: bytes,
    hkdf_input: bytes,
    label: bytes = b"QUIC key expansion",
) -> Dict[str, bytes]:
    """Derive Chromium/gQUIC AES-128-GCM-12 client/server keys & 4-byte IV prefixes via HKDF-SHA256."""
    salt = client_nonce + server_nonce
    info = label + b"\x00" + hkdf_input
    # Standard gQUIC key material: client_key(16), server_key(16), client_iv(4), server_iv(4)
    mat = hkdf_sha256(premaster, salt, info, 40)
    return {
        "client_key": mat[0:16],
        "server_key": mat[16:32],
        "client_iv": mat[32:36],
        "server_iv": mat[36:40],
    }


def diversify_gquic_key(server_key: bytes, server_iv: bytes, div_nonce: bytes) -> Tuple[bytes, bytes]:
    """Apply gQUIC Q043 initial server-key diversification using the 32-byte diversification nonce."""
    mat = hkdf_sha256(server_key + server_iv, div_nonce, b"QUIC key diversification", 20)
    return mat[:16], mat[16:20]


# ======================== 4. RFC 7541 HPACK + Canonical Huffman Decoder ========================

_HPACK_STATIC_TABLE: Tuple[Tuple[str, str], ...] = (
    (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"),
    (":path", "/index.html"), (":scheme", "http"), (":scheme", "https"), (":status", "200"),
    (":status", "204"), (":status", "206"), (":status", "304"), (":status", "400"),
    (":status", "404"), (":status", "500"), ("accept-charset", ""), ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""), ("accept-ranges", ""), ("accept", ""), ("access-control-allow-origin", ""),
    ("age", ""), ("allow", ""), ("authorization", ""), ("cache-control", ""),
    ("content-disposition", ""), ("content-encoding", ""), ("content-language", ""), ("content-length", ""),
    ("content-location", ""), ("content-range", ""), ("content-type", ""), ("cookie", ""),
    ("date", ""), ("etag", ""), ("expect", ""), ("expires", ""),
    ("from", ""), ("host", ""), ("if-match", ""), ("if-modified-since", ""),
    ("if-none-match", ""), ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""),
    ("link", ""), ("location", ""), ("max-forwards", ""), ("proxy-authenticate", ""),
    ("proxy-authorization", ""), ("range", ""), ("referer", ""), ("refresh", ""),
    ("retry-after", ""), ("server", ""), ("set-cookie", ""), ("strict-transport-security", ""),
    ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""),
    ("www-authenticate", ""),
)

_HPACK_HUFFMAN_LENGTHS: Tuple[int, ...] = (
    13,23,28,28,28,28,28,28,28,24,30,28,28,30,28,28,
    28,28,28,28,28,28,30,28,28,28,28,28,28,28,28,28,
     6,10,10,12,13, 6, 8,11,10,10, 8,11, 8, 6, 6, 6,
     5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8,15, 6,12,10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
     7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8,13,19,13,14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
     6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7,15,11,14,13,28,
    20,22,20,20,22,22,22,23,22,23,23,23,23,23,24,23,
    24,24,22,23,24,23,23,23,23,21,22,23,22,23,23,24,
    22,21,20,22,22,23,23,21,23,22,22,24,21,22,23,23,
    21,21,22,21,23,22,23,23,20,22,22,22,23,22,22,23,
    26,26,20,19,22,23,22,25,26,26,26,27,27,26,24,25,
    19,21,26,27,27,26,27,24,21,21,26,26,28,27,27,27,
    20,24,20,21,22,21,21,23,22,22,25,25,24,24,26,23,
    26,27,26,26,27,27,27,27,27,28,27,27,27,27,27,26,
    30,
)


def _build_huff_trie() -> List[List[int]]:
    order = sorted(range(257), key=lambda s: (_HPACK_HUFFMAN_LENGTHS[s], s))
    codes = [0] * 257
    code = 0
    prev_len = 0
    for s in order:
        ln = _HPACK_HUFFMAN_LENGTHS[s]
        code <<= (ln - prev_len)
        codes[s] = code
        code += 1
        prev_len = ln
    # Each node: [left_child, right_child, symbol (-1 if internal)]
    trie: List[List[int]] = [[-1, -1, -1]]
    for s in range(257):
        ln = _HPACK_HUFFMAN_LENGTHS[s]
        c = codes[s]
        node = 0
        for b in range(ln - 1, -1, -1):
            bit = (c >> b) & 1
            nxt = trie[node][bit]
            if nxt == -1:
                nxt = len(trie)
                trie[node][bit] = nxt
                trie.append([-1, -1, -1])
            node = nxt
        trie[node][2] = s
    return trie


_HUFF_TRIE = _build_huff_trie()


def hpack_huffman_decode(data: bytes) -> str:
    out = bytearray()
    node = 0
    bits_since_sym = 0
    all_ones = True
    for byte in data:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            if bit == 0:
                all_ones = False
            nxt = _HUFF_TRIE[node][bit]
            if nxt == -1:
                return out.decode("utf-8", errors="replace")
            node = nxt
            bits_since_sym += 1
            sym = _HUFF_TRIE[node][2]
            if sym != -1:
                if sym == 256:
                    return out.decode("utf-8", errors="replace")
                out.append(sym)
                node = 0
                bits_since_sym = 0
                all_ones = True
    if node != 0 and (bits_since_sym > 7 or not all_ones):
        pass
    return out.decode("utf-8", errors="replace")


class HpackDecoder:
    def __init__(self, max_size: int = 4096) -> None:
        self.max_size = max_size
        self.cur_size = 0
        self.dynamic: collections.deque = collections.deque()

    def _evict(self) -> None:
        while self.cur_size > self.max_size and self.dynamic:
            n, v = self.dynamic.pop()
            self.cur_size -= len(n) + len(v) + 32

    def _insert(self, name: str, value: str) -> None:
        sz = len(name) + len(value) + 32
        if sz > self.max_size:
            self.dynamic.clear()
            self.cur_size = 0
            return
        self.dynamic.appendleft((name, value))
        self.cur_size += sz
        self._evict()

    def _lookup(self, idx: int) -> Tuple[str, str]:
        if 1 <= idx <= len(_HPACK_STATIC_TABLE):
            return _HPACK_STATIC_TABLE[idx - 1]
        didx = idx - len(_HPACK_STATIC_TABLE) - 1
        if 0 <= didx < len(self.dynamic):
            return self.dynamic[didx]
        raise IndexError(f"HPACK index out of range: {idx}")

    @staticmethod
    def _dec_int(buf: bytes, pos: int, prefix_bits: int) -> Tuple[int, int]:
        mask = (1 << prefix_bits) - 1
        val = buf[pos] & mask
        pos += 1
        if val < mask:
            return val, pos
        m = 0
        while pos < len(buf):
            b = buf[pos]
            pos += 1
            val += (b & 0x7F) << m
            if (b & 0x80) == 0:
                break
            m += 7
        return val, pos

    @classmethod
    def _dec_str(cls, buf: bytes, pos: int) -> Tuple[str, int]:
        huff = (buf[pos] & 0x80) != 0
        slen, pos = cls._dec_int(buf, pos, 7)
        raw = buf[pos : pos + slen]
        pos += slen
        if huff:
            return hpack_huffman_decode(raw), pos
        return raw.decode("utf-8", errors="replace"), pos

    def decode(self, block: bytes) -> List[Tuple[str, str]]:
        headers: List[Tuple[str, str]] = []
        pos = 0
        n = len(block)
        while pos < n:
            b = block[pos]
            if b & 0x80:
                idx, pos = self._dec_int(block, pos, 7)
                headers.append(self._lookup(idx))
            elif (b & 0xC0) == 0x40:
                idx, pos = self._dec_int(block, pos, 6)
                name = self._lookup(idx)[0] if idx > 0 else ""
                if idx == 0:
                    name, pos = self._dec_str(block, pos)
                val, pos = self._dec_str(block, pos)
                self._insert(name, val)
                headers.append((name, val))
            elif (b & 0xE0) == 0x20:
                new_sz, pos = self._dec_int(block, pos, 5)
                self.max_size = min(new_sz, 1024 * 1024)
                self._evict()
            else:
                idx, pos = self._dec_int(block, pos, 4)
                name = self._lookup(idx)[0] if idx > 0 else ""
                if idx == 0:
                    name, pos = self._dec_str(block, pos)
                val, pos = self._dec_str(block, pos)
                headers.append((name, val))
        return headers


# ======================== 5. gQUIC Frame & Hook Alignment Helpers ========================


def parse_gquic_stream_frames(pt: bytes) -> List[Tuple[int, int, bool, bytes]]:
    """Extract (stream_id, offset, fin, data) tuples from decrypted gQUIC Q043 plaintext."""
    frames: List[Tuple[int, int, bool, bytes]] = []
    pos = 0
    n = len(pt)
    while pos < n:
        ft = pt[pos]
        pos += 1
        if ft == 0x00:  # PADDING
            break
        if ft & 0x80:  # STREAM frame: 1fdoooss
            fin = (ft & 0x40) != 0
            has_data_len = (ft & 0x20) != 0
            off_code = (ft >> 2) & 0x07
            off_len = 0 if off_code == 0 else (off_code + 1)
            sid_len = (ft & 0x03) + 1
            if pos + sid_len + off_len > n:
                break
            sid = int.from_bytes(pt[pos : pos + sid_len], "big")
            pos += sid_len
            off = int.from_bytes(pt[pos : pos + off_len], "big") if off_len else 0
            pos += off_len
            if has_data_len:
                if pos + 2 > n:
                    break
                dlen = struct.unpack_from(">H", pt, pos)[0]
                pos += 2
            else:
                dlen = n - pos
            data = pt[pos : pos + dlen]
            pos += dlen
            frames.append((sid, off, fin, data))
        elif ft == 0x01:  # RST_STREAM (4 + 8 + 4)
            pos += 16
        elif ft == 0x02:  # CONNECTION_CLOSE
            if pos + 6 > n:
                break
            rlen = struct.unpack_from(">H", pt, pos + 4)[0]
            pos += 6 + rlen
        elif ft == 0x03:  # GOAWAY
            if pos + 10 > n:
                break
            rlen = struct.unpack_from(">H", pt, pos + 8)[0]
            pos += 10 + rlen
        elif ft == 0x04:  # WINDOW_UPDATE (4 + 8)
            pos += 12
        elif ft == 0x05:  # BLOCKED (4)
            pos += 4
        elif ft == 0x06:  # STOP_WAITING
            pos += 1
        elif ft == 0x07:  # PING
            continue
        elif (ft & 0xC0) == 0x40:  # ACK frame (variable; break cleanly if trailing)
            break
        else:
            break
    return frames


def load_derive_keys_hooks(
    hooks_paths: List[Path],
    premaster_arg: int = 0,
    client_nonce_arg: int = 2,
    server_nonce_arg: int = 3,
) -> List[Dict[str, Any]]:
    """Parse native_enter DeriveKeys hits from TraceAOSP native/trace_pid_*.jsonl."""
    hits: List[Dict[str, Any]] = []
    k_pm = f"arg{premaster_arg}_pre"
    k_cn = f"arg{client_nonce_arg}_pre"
    k_sn = f"arg{server_nonce_arg}_pre"
    for p in hooks_paths:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if '"native_enter"' not in line:
                    continue
                try:
                    row = json.loads(line)
                except Exception:
                    continue
                if row.get("type") != "native_enter":
                    continue
                pm_h = row.get(k_pm, "")
                cn_h = row.get(k_cn, "")
                if not pm_h or not cn_h:
                    continue
                hits.append({
                    "ts_us": row.get("ts_us", 0),
                    "pid": row.get("pid", 0),
                    "lr_sym": row.get("lr_sym", ""),
                    "premaster": bytes.fromhex(pm_h)[:32],
                    "client_nonce": bytes.fromhex(cn_h)[:32],
                    "server_nonce": bytes.fromhex(row.get(k_sn, ""))[:52] if row.get(k_sn) else b"",
                })
    return hits


def _maybe_gunzip(data: bytes) -> Tuple[bytes, bool]:
    if len(data) >= 2 and data[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(data), True
        except Exception:
            try:
                return zlib.decompress(data, 16 + zlib.MAX_WBITS), True
            except Exception:
                pass
    return data, False


def cmd_inspect_sll(pcap_path: Path, as_json: bool = False) -> Dict[str, Any]:
    flows: Dict[Tuple[str, str, int, str, int], Dict[str, Any]] = {}
    total_pkts = 0
    linktype = 0
    for pkt in iter_pcap_packets(pcap_path):
        total_pkts += 1
        linktype = pkt["linktype"]
        if pkt["dir"] == "out":
            key = (pkt["l4"], pkt["src_ip"], pkt["src_port"], pkt["dst_ip"], pkt["dst_port"])
        else:
            key = (pkt["l4"], pkt["dst_ip"], pkt["dst_port"], pkt["src_ip"], pkt["src_port"])
        st = flows.get(key)
        if st is None:
            st = {
                "l4": key[0],
                "client": f"{key[1]}:{key[2]}",
                "server": f"{key[3]}:{key[4]}",
                "packets": 0,
                "bytes": 0,
                "sni": "",
                "gquic_version": "",
                "gquic_cid": "",
                "gquic_nonc": "",
            }
            flows[key] = st
        st["packets"] += 1
        st["bytes"] += pkt["raw_len"]
        pl = pkt["payload"]
        if pkt["l4"] == "tcp" and not st["sni"] and pl:
            sni = extract_tls_sni(pl)
            if sni:
                st["sni"] = sni
        elif pkt["l4"] == "udp" and pl:
            gh = parse_gquic_public_header(pl)
            if gh:
                if gh["version"] and not st["gquic_version"]:
                    st["gquic_version"] = gh["version"]
                if gh["cid"] and not st["gquic_cid"]:
                    st["gquic_cid"] = gh["cid"].hex()
            parsed = parse_gquic_tags(pl, b"CHLO")
            if parsed:
                _, tags = parsed
                if "SNI" in tags and not st["sni"]:
                    st["sni"] = tags["SNI"].decode("ascii", errors="ignore")
                if "NONC" in tags and not st["gquic_nonc"]:
                    st["gquic_nonc"] = tags["NONC"].hex()

    ranked = sorted(flows.values(), key=lambda x: x["bytes"], reverse=True)
    summary = {
        "pcap": str(pcap_path),
        "linktype": linktype,
        "linktype_name": "LINKTYPE_LINUX_SLL" if linktype == LINKTYPE_LINUX_SLL else str(linktype),
        "total_packets": total_pkts,
        "flow_count": len(ranked),
        "flows": ranked,
    }
    if as_json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(f"PCAP: {pcap_path} (linktype={summary['linktype_name']}, packets={total_pkts}, flows={len(ranked)})")
        for f in ranked[:40]:
            extra = []
            if f["sni"]:
                extra.append(f"sni={f['sni']}")
            if f["gquic_version"]:
                extra.append(f"gquic={f['gquic_version']} cid={f['gquic_cid']}")
            print(f"  {f['l4'].upper():3s} {f['client']:22s} -> {f['server']:22s} "
                  f"pkts={f['packets']:6d} bytes={f['bytes']:9d} {' '.join(extra)}")
    return summary


def cmd_decrypt_gquic(
    pcap_path: Path,
    hooks_paths: List[Path],
    out_path: Optional[Path] = None,
    premaster_arg: int = 0,
    client_nonce_arg: int = 2,
    server_nonce_arg: int = 3,
) -> Dict[str, Any]:
    """Align gQUIC Q043 connections in pcap with DeriveKeys hook hits & decrypt HTTP/2 streams."""
    hits = load_derive_keys_hooks(hooks_paths, premaster_arg, client_nonce_arg, server_nonce_arg)
    hits_by_nonc: Dict[bytes, List[Dict[str, Any]]] = collections.defaultdict(list)
    for h in hits:
        hits_by_nonc[h["client_nonce"]].append(h)

    # Group UDP packets by CID (or remote 5-tuple)
    conns: Dict[bytes, Dict[str, Any]] = {}
    for pkt in iter_pcap_packets(pcap_path):
        if pkt["l4"] != "udp" or not pkt["payload"]:
            continue
        gh = parse_gquic_public_header(pkt["payload"])
        if not gh or not gh["cid"]:
            continue
        cid = gh["cid"]
        c = conns.get(cid)
        if c is None:
            c = {
                "cid": cid,
                "sni": "",
                "chlo_raw": b"",
                "nonc": b"",
                "scfg_raw": b"",
                "leaf_cert": b"",
                "div_nonce": b"",
                "packets": [],
            }
            conns[cid] = c
        c["packets"].append((pkt["dir"], pkt["ts_us"], gh))
        if gh["div_nonce"] and not c["div_nonce"]:
            c["div_nonce"] = gh["div_nonce"]
        if not c["chlo_raw"]:
            parsed = parse_gquic_tags(gh["body"], b"CHLO")
            if parsed:
                raw_chlo, tags = parsed
                c["chlo_raw"] = raw_chlo
                if "SNI" in tags:
                    c["sni"] = tags["SNI"].decode("ascii", errors="ignore")
                if "NONC" in tags:
                    c["nonc"] = tags["NONC"]
        if not c["scfg_raw"]:
            rej = parse_gquic_tags(gh["body"], b"REJ")
            if rej:
                _, rtags = rej
                if "SCFG" in rtags:
                    c["scfg_raw"] = rtags["SCFG"]

    decrypted_flows: List[Dict[str, Any]] = []
    decrypted_conns = 0
    decrypted_pkts = 0

    for cid, c in conns.items():
        if not c["nonc"] or c["nonc"] not in hits_by_nonc:
            continue
        conn_hits = hits_by_nonc[c["nonc"]]
        hkdf_input = cid + c["chlo_raw"] + c["scfg_raw"] + c["leaf_cert"]

        # Candidate key sets: initial (1st hit) + forward-secure (2nd hit if present)
        key_sets: List[Tuple[str, Dict[str, bytes]]] = []
        for idx, h in enumerate(conn_hits):
            lbl = b"QUIC key expansion" if idx == 0 else b"QUIC forward secure key expansion"
            ks = derive_gquic_keys(h["premaster"], h["client_nonce"], h["server_nonce"], hkdf_input, lbl)
            if idx == 0 and c["div_nonce"]:
                sk, siv = diversify_gquic_key(ks["server_key"], ks["server_iv"], c["div_nonce"])
                ks["server_key_div"] = sk
                ks["server_iv_div"] = siv
            key_sets.append(("initial" if idx == 0 else "forward_secure", ks))

        c_hpack = HpackDecoder()
        s_hpack = HpackDecoder()
        streams: Dict[Tuple[str, int], bytearray] = collections.defaultdict(bytearray)
        conn_ok = False

        for direction, ts_us, gh in c["packets"]:
            pn_le = struct.pack("<Q", gh["pkt_num"])
            pt = None
            for _stage, ks in key_sets:
                if direction == "out":
                    cand_pairs = [(ks["client_key"], ks["client_iv"] + pn_le)]
                else:
                    cand_pairs = [(ks["server_key"], ks["server_iv"] + pn_le)]
                    if "server_key_div" in ks:
                        cand_pairs.insert(0, (ks["server_key_div"], ks["server_iv_div"] + pn_le))
                for k, iv in cand_pairs:
                    pt = aes128_gcm_open(k, iv, gh["ad"], gh["body"], tag_len=12)
                    if pt is not None:
                        break
                if pt is not None:
                    break
            if pt is None:
                continue
            conn_ok = True
            decrypted_pkts += 1
            for sid, _off, _fin, sdata in parse_gquic_stream_frames(pt):
                if sid == 3:
                    # HTTP/2 HEADERS frames carried on gQUIC stream 3
                    dec = c_hpack if direction == "out" else s_hpack
                    off = 0
                    while off + 9 <= len(sdata):
                        flen = (sdata[off] << 16) | (sdata[off + 1] << 8) | sdata[off + 2]
                        ftype = sdata[off + 3]
                        flags = sdata[off + 4]
                        hsid = struct.unpack_from(">I", sdata, off + 5)[0] & 0x7FFFFFFF
                        if off + 9 + flen > len(sdata):
                            break
                        payload = sdata[off + 9 : off + 9 + flen]
                        off += 9 + flen
                        if ftype == 0x01:
                            ppos = 0
                            pad = 0
                            if flags & 0x08:
                                pad = payload[0]
                                ppos += 1
                            if flags & 0x20:
                                ppos += 5
                            hblk = payload[ppos : len(payload) - pad]
                            try:
                                hdrs = dec.decode(hblk)
                                decrypted_flows.append({
                                    "cid": cid.hex(),
                                    "sni": c["sni"],
                                    "stream_id": hsid,
                                    "direction": direction,
                                    "ts_us": ts_us,
                                    "headers": dict(hdrs),
                                })
                            except Exception:
                                pass
                elif sid > 3 and (sid & 1) == 1:
                    streams[(direction, sid)].extend(sdata)

        if conn_ok:
            decrypted_conns += 1
            for fl in decrypted_flows:
                if fl["cid"] != cid.hex():
                    continue
                raw_b = bytes(streams.get((fl["direction"], fl["stream_id"]), b""))
                if raw_b:
                    dec_b, was_gz = _maybe_gunzip(raw_b)
                    fl["body_bytes"] = len(raw_b)
                    fl["body_decompressed"] = was_gz
                    fl["body_preview"] = "".join(
                        chr(x) if (32 <= x < 127 or x in (9, 10, 13)) else "."
                        for x in dec_b[:1024]
                    )

    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as wf:
            for fl in decrypted_flows:
                wf.write(json.dumps(fl, ensure_ascii=False) + "\n")

    return {
        "ok": True,
        "pcap": str(pcap_path),
        "derive_keys_hits": len(hits),
        "gquic_connections_seen": len(conns),
        "decrypted_connections": decrypted_conns,
        "decrypted_packets": decrypted_pkts,
        "http_flows": len(decrypted_flows),
        "out_path": str(out_path) if out_path else None,
        "flows": decrypted_flows[:20],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="TraceAOSP offline Linux-SLL PCAP + gQUIC Q043 + HPACK helper")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect-sll", help="Parse LINKTYPE_LINUX_SLL (113) .pcap & summarize flows/SNI/gQUIC CHLO")
    p_ins.add_argument("pcap", type=Path)
    p_ins.add_argument("--json", action="store_true")

    p_hp = sub.add_parser("decode-hpack", help="Decode an RFC 7541 HPACK header block (hex string)")
    p_hp.add_argument("hex_block")

    p_dec = sub.add_parser("decrypt-gquic", help="Decrypt gQUIC Q043 .pcap using DeriveKeys native hook logs")
    p_dec.add_argument("pcap", type=Path)
    p_dec.add_argument("--hooks", type=Path, nargs="+", required=True, help="Pulled native/trace_pid_*.jsonl file(s)")
    p_dec.add_argument("--out", type=Path, default=None, help="Output JSONL file for decrypted HTTP flows")
    p_dec.add_argument("--premaster-arg", type=int, default=0)
    p_dec.add_argument("--client-nonce-arg", type=int, default=2)
    p_dec.add_argument("--server-nonce-arg", type=int, default=3)

    ns = ap.parse_args()
    if ns.cmd == "inspect-sll":
        cmd_inspect_sll(ns.pcap, as_json=ns.json)
        return 0
    if ns.cmd == "decode-hpack":
        dec = HpackDecoder()
        hdrs = dec.decode(bytes.fromhex(ns.hex_block.strip()))
        print(json.dumps([{"name": k, "value": v} for k, v in hdrs], indent=2, ensure_ascii=False))
        return 0
    if ns.cmd == "decrypt-gquic":
        res = cmd_decrypt_gquic(
            ns.pcap, ns.hooks, ns.out, ns.premaster_arg, ns.client_nonce_arg, ns.server_nonce_arg
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
