"""Minimal, robust SNMP v1/v2c client (GET / GETNEXT / GETBULK walk).

Replaces the previous hand-rolled parser which used fixed byte offsets: it broke
once the request-id reached 128 (2-byte INTEGER), so walks silently stopped
after ~127 ONUs, it ignored the configured port and opened a new socket for
every single row.
"""
import random
import socket
import time

INTEGER, OCTET, NULL, OID = 0x02, 0x04, 0x05, 0x06
SEQ = 0x30
T_IPADDR, T_COUNTER32, T_GAUGE32, T_TICKS, T_OPAQUE, T_COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x44, 0x46
NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB = 0x80, 0x81, 0x82
PDU_GET, PDU_GETNEXT, PDU_RESPONSE, PDU_GETBULK = 0xA0, 0xA1, 0xA2, 0xA5


class OctetStr(str):
    """Decoded octet string that still remembers its raw bytes (MAC addresses are binary)."""
    raw = b""


class SnmpError(Exception):
    pass


class SnmpTimeout(SnmpError):
    pass


# --------------------------------------------------------------------- encoding
def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, payload):
    return bytes([tag]) + _len(len(payload)) + payload


def _int(n):
    if n == 0:
        body = b"\x00"
    else:
        length = (n.bit_length() + 8) // 8  # room for sign bit
        body = n.to_bytes(length, "big", signed=True)
    return _tlv(INTEGER, body)


def parse_oid(s):
    return tuple(int(x) for x in str(s).strip(".").split(".") if x != "")


def oid_str(t):
    return ".".join(str(x) for x in t)


def _oid(t):
    if len(t) < 2:
        raise SnmpError("OID too short")
    body = bytearray([t[0] * 40 + t[1]])
    for p in t[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append((p & 0x7F) | 0x80)
            p >>= 7
        body.extend(reversed(chunk))
    return _tlv(OID, bytes(body))


# --------------------------------------------------------------------- decoding
def _read(buf, off):
    """Return (tag, value_bytes, next_offset)."""
    if off + 2 > len(buf):
        raise SnmpError("truncated packet")
    tag = buf[off]
    ln = buf[off + 1]
    off += 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or off + n > len(buf):
            raise SnmpError("bad length")
        ln = int.from_bytes(buf[off:off + n], "big")
        off += n
    if off + ln > len(buf):
        raise SnmpError("truncated value")
    return tag, buf[off:off + ln], off + ln


def _dec_oid(b):
    if not b:
        return ()
    parts = [b[0] // 40, b[0] % 40]
    val = 0
    for c in b[1:]:
        val = (val << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(val)
            val = 0
    return tuple(parts)


def _dec_value(tag, b):
    if tag == INTEGER:
        return int.from_bytes(b, "big", signed=True) if b else 0
    if tag in (T_COUNTER32, T_GAUGE32, T_TICKS, T_COUNTER64):
        return int.from_bytes(b, "big") if b else 0
    if tag == OCTET:
        try:
            s = OctetStr(b.decode("utf-8"))
        except UnicodeDecodeError:
            s = OctetStr(b.decode("latin-1"))
        s.raw = bytes(b)
        return s
    if tag == OID:
        return oid_str(_dec_oid(b))
    if tag == T_IPADDR and len(b) == 4:
        return ".".join(str(x) for x in b)
    if tag in (NULL, NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB):
        return None
    return b.hex()


def _decode_response(data, req_id):
    tag, body, _ = _read(data, 0)
    if tag != SEQ:
        raise SnmpError("not an SNMP message")
    _, _ver, off = _read(body, 0)
    _, _comm, off = _read(body, off)
    ptag, pdu, _ = _read(body, off)
    if ptag != PDU_RESPONSE:
        raise SnmpError(f"unexpected PDU 0x{ptag:02x}")
    _, rid, o = _read(pdu, 0)
    if int.from_bytes(rid, "big", signed=True) != req_id:
        return None  # stale / foreign packet
    _, est, o = _read(pdu, o)
    _, eidx, o = _read(pdu, o)
    status = int.from_bytes(est, "big")
    if status:
        raise SnmpError(f"SNMP error-status {status}")
    _, vbl, _ = _read(pdu, o)
    out, o = [], 0
    while o < len(vbl):
        _, vb, o = _read(vbl, o)
        t1, oidb, p = _read(vb, 0)
        t2, val, _ = _read(vb, p)
        out.append((_dec_oid(oidb), t2, _dec_value(t2, val)))
    return out


# ----------------------------------------------------------------------- client
class SnmpClient:
    def __init__(self, host, community="public", port=161, timeout=2.0, retries=1, version=1):
        self.host, self.port = host, int(port)
        self.community = community.encode()
        self.timeout, self.retries, self.version = timeout, retries, version  # 1 == v2c
        self.sock = None
        self._rid = random.randint(1, 0x3FFFFFFF)

    def __enter__(self):
        info = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_DGRAM)[0]
        self.sock = socket.socket(info[0], socket.SOCK_DGRAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(info[4])
        return self

    def __exit__(self, *a):
        if self.sock:
            self.sock.close()
            self.sock = None

    def _request(self, pdu_tag, vb_oids, a=0, b=0):
        self._rid = (self._rid + 1) & 0x3FFFFFFF
        rid = self._rid
        vbs = b"".join(_tlv(SEQ, _oid(o) + _tlv(NULL, b"")) for o in vb_oids)
        pdu = _tlv(pdu_tag, _int(rid) + _int(a) + _int(b) + _tlv(SEQ, vbs))
        msg = _tlv(SEQ, _int(self.version) + _tlv(OCTET, self.community) + pdu)
        last = None
        for _ in range(self.retries + 1):
            try:
                self.sock.send(msg)
                deadline = time.time() + self.timeout
                while True:
                    self.sock.settimeout(max(0.05, deadline - time.time()))
                    data = self.sock.recv(65535)
                    res = _decode_response(data, rid)
                    if res is not None:
                        return res
            except socket.timeout:
                last = SnmpTimeout(f"no response from {self.host}:{self.port}")
            except (ConnectionRefusedError, OSError) as e:
                last = SnmpTimeout(str(e))
        raise last or SnmpTimeout("timeout")

    def get(self, *oids):
        """GET one or more OIDs -> {oid_string: value}."""
        res = self._request(PDU_GET, [parse_oid(o) for o in oids])
        return {oid_str(o): v for o, t, v in res}

    def walk(self, base, max_rows=5000, bulk=20, partial=False):
        """Walk a subtree -> {oid_string: value}. Uses GETBULK on v2c."""
        base_t = parse_oid(base)
        cur, out = base_t, {}
        while len(out) < max_rows:
            try:
                if self.version == 1:
                    res = self._request(PDU_GETBULK, [cur], 0, bulk)
                else:
                    res = self._request(PDU_GETNEXT, [cur])
            except SnmpError:
                if partial and out:      # slow OLT: keep what we already have
                    break
                raise
            if not res:
                break
            done = False
            for o, t, v in res:
                if t == END_OF_MIB or o[:len(base_t)] != base_t or o <= cur:
                    done = True
                    break
                out[oid_str(o)] = v
                cur = o
            if done:
                break
        return out
