#!/usr/bin/env python3
"""
SIAM FAST GEN — 4-account batch generator (NO PASSWORD)

Usage:
    python siam_fastgen.py                          # run 4 accounts

Or import:
    from siam_fastgen import generate_batch, launch_batch

    accounts = generate_batch(4, region="BD")       # blocking, ~1-2s
    launch_batch(4, callback=my_func)               # instant return, callback later
"""
import collections, concurrent.futures, hashlib, hmac, json, os, random
import re, socket, string, sys, threading, time, uuid, warnings
from datetime import datetime, timezone

import requests
import urllib3

try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad
    _HAS_PYCRYPTO = True
except ImportError:
    _HAS_PYCRYPTO = False

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings("ignore")

# ==================== CONSTANTS ====================
LOGIN_HOST = "loginbp.ppmainecoonghj.com"
RELEASE_VERSION = "OB55"
CLIENT_VERSION = "1.134.21"
CLIENT_VERSION_CODE = "2019121269"
LANG = "en"
OUTPUT_FOLDER = "siam_accounts"

# ==================== BIO (AUTO SET ON ALL ACCOUNTS) ====================
BIO_TEXT = "[B][C][I]OWNERㅤᎡᥱꀤ\n[00FF00]CHANELㅤ @REI_officeal"

HKEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
xK = b"Yg&tc%DEuh6%Zc^8"
xV = b"6oyZDr22E3ychjM%"
MSDK_UA = f"GarenaMSDK/4.0.42(NX809J ;Android 9;en;US;app {CLIENT_VERSION} 2024010012;)"

FIELD22_HEX = (
    "47475245010101008202000048d0c6912766f3f72cedb7201cf7a7098d74888b"
    "9eb4070aec58e1cd29f26559fb3b8d32cc302d17c00fe629c20b94bece7b7586"
    "7df5d2c63ad694fe754b06ca5f200fcc316532ee2d705c69d64e873a976d73f1"
    "bada85dedb1271bfd90f13e6eb1f607b197ea5741550829c40b5b9ab59f305fd"
    "460c462ac2ba9a50561b453053303105b3329e6aef4bf468da4ae276023c26fa"
    "39932d0ec40d874a849550e72f67b2f1e0974f835df6a8b5f3cd886483abd0da"
    "7cbccc6cd4df72aa5b104e63ea2bfeaf7b08d5176d2a9b128b8630468f625392"
    "397e2e43f63969e842f6e2c001c6da1cab2660eacaf8fdbc20520e1316a53840"
    "6c480f3eefae89171f542b6aa5a8da797673764b0b05ac26a31511759cbdad68"
    "26ab621d208e0cf5282a76eb8453f8f768fd8d52dd408d64c0063149605de6af"
    "9b34bdf22202ea8d132cd797bbfb6ac72455000c493b18085957df0144f73b36"
    "b1aec77f8f5ca3c838d1c2b7e065db59df08b0e8b87dc6769a12ed8ed729c5a3"
    "c58468afc6f0c52604a3448b3dbca6a587ccff08bbdcd22e7671699499427421"
    "42f52f837bfe97f49c801cad0b2d3fd22101188bd5e1dafeeabc4259abe0c7f2"
    "b96c5ded89eac5843e7cb95177755b6cf63edd6abaccf03fadcb7084988b2c28"
    "d7f3574da8775f6a2de3a429513837ad8319fefa6eb9bfaa1a1a8b06f9d58778"
    "c953ab1fc38b4569879416e65625d15ce233cbfffb2cbd56aeb16e07e05da7a5"
    "2bff20f1d4e11643a328b28105ab74256507f9fccab3bfd0575b4b6fb0fdbeb4"
    "48c9a1e4e780a4dfdabb2b487cd83f42764816d9a6f3e313349b95ce6fb5ca6d"
    "bb60d2f5c3b5157da94c84e2b7ce0e47e5dcbf4d7c146089b104979a5627e4f7"
    "0a0a8d51a9ce358761119e0eb5ec3d2d7fea4f87227f9dfeaeb3a4ccd2b4cd38"
    "caa754c827d45ff0d00d520db11a49fdb6f0b4010203"
)

KEYSTREAM = [
    0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31,
    0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30,
]

SUPER_ALL = "⁰¹²³⁴⁵⁶⁷⁸⁹"

_TLS = threading.local()
_SAVE_LOCK = threading.Lock()


# ==================== SESSION ====================
def _get_session():
    s = getattr(_TLS, "session", None)
    if s is None:
        s = requests.Session()
        s.verify = False
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=20, pool_maxsize=20, max_retries=0, pool_block=False
        )
        s.mount("https://", adapter)
        s.mount("http://", adapter)
        s.headers.update({"Accept-Encoding": "gzip, deflate", "Connection": "Keep-Alive"})
        _TLS.session = s
    return s


# ==================== CRYPTO ====================
def _gen_sig(payload: str) -> str:
    return hmac.new(HKEY.encode(), payload.encode(), hashlib.sha256).hexdigest()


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
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)


def _xtime(a):
    return (((a << 1) ^ 0x1B) & 0xFF) if (a & 0x80) else (a << 1)


def _aes_key_expansion(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_AES_SBOX[temp[1]] ^ _AES_RCON[i // 4 - 1],
                    _AES_SBOX[temp[2]], _AES_SBOX[temp[3]], _AES_SBOX[temp[0]]]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return w


_XK_EXPANDED = _aes_key_expansion(xK)


def _aes_encrypt_block(block):
    w = _XK_EXPANDED
    s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]
    for c in range(4):
        for r in range(4):
            s[r][c] ^= w[c][r]
    for rnd in range(1, 11):
        for r in range(4):
            for c in range(4):
                s[r][c] = _AES_SBOX[s[r][c]]
        s[1] = s[1][1:] + s[1][:1]
        s[2] = s[2][2:] + s[2][:2]
        s[3] = s[3][3:] + s[3][:3]
        if rnd < 10:
            for c in range(4):
                a0, a1, a2, a3 = s[0][c], s[1][c], s[2][c], s[3][c]
                t = a0 ^ a1 ^ a2 ^ a3
                s[0][c] ^= t ^ _xtime(a0 ^ a1)
                s[1][c] ^= t ^ _xtime(a1 ^ a2)
                s[2][c] ^= t ^ _xtime(a2 ^ a3)
                s[3][c] ^= t ^ _xtime(a3 ^ a0)
        for c in range(4):
            for r in range(4):
                s[r][c] ^= w[4 * rnd + c][r]
    return bytes(s[r][c] for c in range(4) for r in range(4))


def _aes_encrypt(data):
    if _HAS_PYCRYPTO:
        return AES.new(xK, AES.MODE_CBC, xV).encrypt(pad(data, 16))
    pad_len = 16 - (len(data) % 16)
    padded = data + bytes([pad_len] * pad_len)
    prev = xV
    out = bytearray()
    for i in range(0, len(padded), 16):
        blk = bytes(padded[i + j] ^ prev[j] for j in range(16))
        enc = _aes_encrypt_block(blk)
        out.extend(enc)
        prev = enc
    return bytes(out)


def _encode_varint(n):
    if n < 0:
        n &= (1 << 64) - 1
    out = []
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        out.append(b)
        if not n:
            break
    return bytes(out)


def _proto(fields):
    out = bytearray()
    for f in sorted(fields):
        v = fields[f]
        if isinstance(v, int):
            out += _encode_varint((f << 3) | 0) + _encode_varint(v)
        elif isinstance(v, (str, bytes)):
            b = v.encode() if isinstance(v, str) else v
            out += _encode_varint((f << 3) | 2) + _encode_varint(len(b)) + b
        elif isinstance(v, dict):
            nested = _proto(v)
            out += _encode_varint((f << 3) | 2) + _encode_varint(len(nested)) + nested
    return bytes(out)


def _first_varint(data, want):
    off = 0
    while off < len(data):
        key = shift = 0
        while True:
            b = data[off]; off += 1
            key |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        fn, wt = key >> 3, key & 7
        if wt == 0:
            v = shift = 0
            while True:
                b = data[off]; off += 1
                v |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            if fn == want:
                return v
        elif wt == 2:
            ln = shift = 0
            while True:
                b = data[off]; off += 1
                ln |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            off += ln
        elif wt == 1:
            off += 8
        elif wt == 5:
            off += 4
        else:
            break
    return None


# ==================== GENERATORS ====================
def generate_stylish_name(custom_base=""):
    return f"Ꭱᥱꀤ┋βⲟⲦ{''.join(random.choices(SUPER_ALL, k=4))}"


def generate_password():
    return f"REI_OFC_{''.join(random.choices(string.ascii_uppercase + string.digits, k=7))}"


def get_server_time():
    now = datetime.now(timezone.utc)
    return int(now.timestamp()), now.strftime("%Y-%m-%d %H:%M:%S")


# ==================== HTTP DEADLINE HELPER ====================
def _req(sess, method, url, deadline, **kwargs):
    remaining = deadline - time.monotonic()
    if remaining <= 0.12:
        raise TimeoutError("deadline exceeded")
    kwargs["timeout"] = (min(remaining, 1.5), min(remaining, 2.2))
    return sess.request(method, url, **kwargs)


# ==================== FAST API CALLS ====================
def _try_register_fast(deadline, proxy_url=None):
    try:
        sess = _get_session()
        password = generate_password()
        body = json.dumps({"app_id": 100067, "client_type": 2,
                           "password": password, "source": 2}, separators=(",", ":"))
        headers = {
            "User-Agent": MSDK_UA,
            "Authorization": f"Signature {_gen_sig(body)}",
            "Accept": "application/json",
            "Content-Type": "application/json; charset=utf-8",
            "Host": "100067.connect.garena.com",
            "Connection": "Keep-Alive",
        }
        prox = {"http": proxy_url, "https": proxy_url} if proxy_url else None
        r = _req(sess, "POST",
                 "https://100067.connect.garena.com/api/v2/oauth/guest:register",
                 deadline, headers=headers, data=body, proxies=prox)
        if r.status_code == 200:
            j = r.json()
            if "data" in j and "uid" in j["data"]:
                return str(j["data"]["uid"]), password
    except Exception:
        pass
    return None, None


def _try_token_fast(uid, password, deadline, proxy_url=None):
    try:
        sess = _get_session()
        body = json.dumps({
            "client_id": 100067, "client_secret": HKEY, "client_type": 2,
            "password": password, "response_type": "token", "uid": int(uid),
        }, separators=(",", ":"))
        headers = {
            "User-Agent": MSDK_UA,
            "Accept": "application/json",
            "Content-Type": "application/json; charset=utf-8",
            "Host": "100067.connect.garena.com",
            "Connection": "Keep-Alive",
        }
        prox = {"http": proxy_url, "https": proxy_url} if proxy_url else None
        r = _req(sess, "POST",
                 "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant",
                 deadline, headers=headers, data=body, proxies=prox)
        if r.status_code == 200:
            j = r.json()
            if "data" in j and "access_token" in j["data"]:
                d = j["data"]
                return {"access_token": d["access_token"], "open_id": d.get("open_id", "")}
    except Exception:
        pass
    return None


def _try_major_register_fast(open_id, access_token, base_name, sync_ts, deadline, proxy_url=None):
    try:
        sess = _get_session()
        encoded = "".join(chr(ord(c) ^ KEYSTREAM[i % len(KEYSTREAM)])
                          for i, c in enumerate(open_id))
        headers = {
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*", "X-GA-SV": str(sync_ts),
            "Authorization": "Bearer", "X-GA": "v1 1",
            "ReleaseVersion": RELEASE_VERSION,
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1",
            "Host": LOGIN_HOST, "Connection": "Keep-Alive",
        }
        fields = {
            1: base_name[:12], 2: access_token, 3: open_id, 5: 102000007,
            6: 4, 7: 1, 8: 4, 13: 1, 14: encoded.encode("latin1"),
            15: LANG, 16: 1, 20: CLIENT_VERSION, 21: 1,
            22: bytes.fromhex(FIELD22_HEX),
        }
        payload = _aes_encrypt(_proto(fields))
        prox = {"http": proxy_url, "https": proxy_url} if proxy_url else None
        r = _req(sess, "POST", f"https://{LOGIN_HOST}/MajorRegister",
                 deadline, data=payload, headers=headers, proxies=prox)
        if r.status_code == 200:
            aid = _first_varint(r.content, 3)
            if aid:
                return str(aid), base_name[:12]
    except Exception:
        pass
    return None, None


def _try_major_login_fast(payload, sync_ts, deadline, proxy_url=None):
    try:
        sess = _get_session()
        headers = {
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*", "Accept-Encoding": "deflate, gzip",
            "X-GA-SV": str(sync_ts), "X-GA": "v1 1",
            "ReleaseVersion": RELEASE_VERSION,
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1", "Host": LOGIN_HOST,
        }
        prox = {"http": proxy_url, "https": proxy_url} if proxy_url else None
        r = _req(sess, "POST", f"https://{LOGIN_HOST}/MajorLogin",
                 deadline, headers=headers, data=payload, proxies=prox)
        if r.status_code in (200, 201) and r.content:
            return _parse_major_login_res(r.content)
    except Exception:
        pass
    return None


def _decode_pb_minimal(data):
    result = {}
    offset = 0
    n = len(data)
    while offset < n:
        tag = 0
        shift = 0
        while offset < n:
            b = data[offset]; offset += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
            if shift > 35:
                return result
        if tag == 0:
            break
        field = tag >> 3
        wt = tag & 0x7
        if wt == 0:
            val = 0; shift = 0
            while offset < n:
                b = data[offset]; offset += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
                if shift > 63:
                    return result
            result[field] = val
        elif wt == 2:
            length = 0; shift = 0
            while offset < n:
                b = data[offset]; offset += 1
                length |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
                if shift > 28:
                    return result
            if length > n - offset:
                break
            value = data[offset:offset + length]; offset += length
            try:
                result[field] = value.decode("utf-8")
            except UnicodeDecodeError:
                result[field] = value
        elif wt == 5:
            offset += 4
        elif wt == 1:
            offset += 8
        else:
            break
    return result


def _try_get_login_data_detail(payload, server_url, jwt, sync_ts, deadline, proxy_url=None):
    if not (server_url and jwt):
        return False, "", ""
    try:
        sess = _get_session()
        url = f"{server_url.rstrip('/')}/GetLoginData"
        host = url.split("://", 1)[-1].split("/", 1)[0] or LOGIN_HOST
        headers = {
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*", "Accept-Encoding": "deflate, gzip",
            "X-GA-SV": str(sync_ts), "Authorization": f"Bearer {jwt}",
            "X-GA": "v1 1", "ReleaseVersion": RELEASE_VERSION,
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1", "Host": host,
        }
        prox = {"http": proxy_url, "https": proxy_url} if proxy_url else None
        r = _req(sess, "POST", url, deadline, headers=headers, data=payload, proxies=prox)
        if r.status_code == 200 and r.content and len(r.content) > 20:
            decoded = _decode_pb_minimal(r.content)
            func_addrs = decoded.get(14) or ""
            info_addrs = decoded.get(32) or ""
            if isinstance(func_addrs, (bytes, bytearray)):
                func_addrs = func_addrs.decode("utf-8", errors="ignore")
            if isinstance(info_addrs, (bytes, bytearray)):
                info_addrs = info_addrs.decode("utf-8", errors="ignore")
            return True, str(func_addrs), str(info_addrs)
    except Exception:
        pass
    return False, "", ""


def _try_get_login_data_fast(payload, server_url, jwt, sync_ts, deadline, proxy_url=None):
    ok, _, _ = _try_get_login_data_detail(
        payload, server_url, jwt, sync_ts, deadline, proxy_url=proxy_url
    )
    return ok


def _bg_bio(jwt, srv_url):
    try:
        upload_bio_sync(jwt, BIO_TEXT, srv_url)
    except Exception:
        pass


def upload_bio_sync(jwt, bio_text, base_url):
    if not jwt:
        return False
    try:
        sess = _get_session()
        endpoints = []
        if base_url:
            base = base_url.rstrip("/")
            endpoints.append(f"{base}/UpdateSocialBasicInfo")
            endpoints.append(f"{base}/SetSocialSignature")
        endpoints.append(f"https://{LOGIN_HOST}/UpdateSocialBasicInfo")
        payload_variants = [
            {2: 17, 8: str(bio_text), 9: 1},
            {1: str(bio_text)},
            {2: 17, 5: {}, 6: {}, 8: str(bio_text), 9: 1, 11: {}, 12: {}},
        ]
        for ep in endpoints:
            host = ep.split("://", 1)[-1].split("/", 1)[0]
            headers = {
                "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
                "Accept": "*/*", "Accept-Encoding": "deflate, gzip",
                "X-GA": "v1 1", "ReleaseVersion": RELEASE_VERSION,
                "Content-Type": "application/x-www-form-urlencoded",
                "X-Unity-Version": "2018.4.12f1",
                "Authorization": f"Bearer {jwt}",
                "Host": host, "Connection": "Keep-Alive",
            }
            for pld in payload_variants:
                try:
                    enc = _aes_encrypt(_proto(pld))
                    r = sess.post(ep, headers=headers, data=enc, timeout=(3.0, 4.0))
                    if r.status_code in (200, 201) and r.content:
                        return True
                except Exception:
                    pass
    except Exception:
        pass
    return False


# ==================== PARSE MAJOR LOGIN ====================
def _parse_major_login_res(raw):
    if not raw or len(raw) < 20:
        return None
    offsets = [0, 64] + [o for o in range(1, min(128, len(raw))) if o != 64]
    for off in offsets:
        if off >= len(raw):
            continue
        buf = raw[off:]
        pos, n, fields, ok = 0, len(buf), {}, True
        while pos < n:
            key = shift = 0
            try:
                while True:
                    b = buf[pos]; pos += 1
                    key |= (b & 0x7F) << shift
                    if not (b & 0x80):
                        break
                    shift += 7
            except Exception:
                ok = False; break
            fn, wt = key >> 3, key & 7
            if fn == 0:
                ok = False; break
            try:
                if wt == 0:
                    v = shift = 0
                    while True:
                        b = buf[pos]; pos += 1
                        v |= (b & 0x7F) << shift
                        if not (b & 0x80):
                            break
                        shift += 7
                    fields.setdefault(fn, v)
                elif wt == 2:
                    ln = shift = 0
                    while True:
                        b = buf[pos]; pos += 1
                        ln |= (b & 0x7F) << shift
                        if not (b & 0x80):
                            break
                        shift += 7
                    if pos + ln > n:
                        ok = False; break
                    fields.setdefault(fn, buf[pos:pos + ln])
                    pos += ln
                elif wt == 1:
                    pos += 8
                elif wt == 5:
                    pos += 4
                else:
                    ok = False; break
            except Exception:
                ok = False; break
        if ok and pos == n and 8 in fields and isinstance(fields[8], bytes):
            try:
                jwt_tok = fields[8].decode("utf-8").strip()
                if len(jwt_tok) > 40 and "." in jwt_tok:
                    reg_str = fields.get(2, b"").decode("utf-8", errors="ignore").strip() if isinstance(fields.get(2), bytes) else ""
                    url_str = fields.get(10, b"").decode("utf-8", errors="ignore").strip() if isinstance(fields.get(10), bytes) else ""
                    aes_ak, iv_i = xK, xV
                    for kf, vf in ((22, 23), (24, 25), (6, 7)):
                        kv = fields.get(kf)
                        vv = fields.get(vf)
                        if isinstance(kv, (bytes, bytearray)) and len(kv) == 16 and isinstance(vv, (bytes, bytearray)) and len(vv) == 16:
                            aes_ak, iv_i = bytes(kv), bytes(vv)
                            break
                    srv_ts = fields.get(21)
                    if not isinstance(srv_ts, int) or srv_ts <= 0:
                        srv_ts = int(time.time())
                    return {
                        "jwt_token": jwt_tok,
                        "region": reg_str,
                        "server_url": url_str,
                        "aes_ak": aes_ak,
                        "iv_i": iv_i,
                        "server_time": srv_ts,
                    }
            except Exception:
                pass
    return None


# ==================== LOGIN PAYLOAD ====================
def build_login_payload(access_token, open_id, server_time_str, region):
    dev_uuid = f"Google|{uuid.uuid4()}"
    P = {}
    if region == "IND":
        P[3] = server_time_str; P[4] = "free fire"; P[5] = 1; P[7] = CLIENT_VERSION
        P[8] = "Android OS 14 / API-34 (UP1A.231005.007/E156BXXS6AYD4)"
        P[9] = "Handheld"; P[10] = "airtel"; P[11] = "CarrierDataNetwork"
        P[12] = 2340; P[13] = 1080; P[14] = "295"
        P[15] = "ARM64 FP ASIMD AES | 2200 | 8"; P[16] = 5586
        P[17] = "Mali-G57 MC2"; P[18] = "OpenGL ES 3.2 v1.r38p1"
        P[19] = dev_uuid
        P[20] = f"27.61.{random.randint(1,254)}.{random.randint(1,254)}"
        P[21] = "en"; P[22] = open_id; P[23] = "4"
        P[24] = "Handheld"; P[25] = "samsung SM-A155F"; P[26] = "IND"
        P[29] = access_token; P[30] = 1; P[41] = "airtel"; P[42] = "4G"
        P[57] = "7428b253defc164018c604a1ebbfebdf"
        P[60] = 108009; P[61] = 3859; P[62] = 5023; P[64] = 3987
        P[65] = 108009; P[66] = 3987; P[67] = 108009; P[70] = 4; P[73] = 3
        P[74] = "/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/lib/arm64"
        P[76] = 3
        P[77] = "dd9d4c174e0472d34b7fd34bd5924bc9|/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/base.apk"
        P[78] = 3; P[79] = 2; P[81] = "64"; P[83] = CLIENT_VERSION_CODE
        P[85] = 3; P[86] = "OpenGLES2"; P[87] = 8191; P[88] = 4
        P[90] = "Coimbatore"; P[91] = "TN"; P[92] = random.randint(5000, 9500); P[93] = "android"
        P[94] = "KqsHT54jON6bxITmlrRyOrXWBqKqZ4BoqPzT/mhtriAfRt2dt7gC8pnAJfj11alcEUA5sD8BshSYQhxXT9RFmU6YzcI1FKK4MwxJcF4+kvelPD1H"
        P[95] = 111207; P[96] = '{"cur_rate":null,"support_etc2":false}'
        P[97] = 1; P[99] = "4"; P[100] = "4"; P[102] = _proto({8: 3602980918476556118})
        P[104] = 11921; P[105] = 1
        P[106] = "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|dff941d41e6e3a9e76f05ed71fdc8d87"
        P[107] = "1.6168622e0868ddbd"
    else:
        P[3] = server_time_str; P[4] = "free fire"; P[5] = 1; P[7] = CLIENT_VERSION
        P[8] = "Android OS 14 / API-34 (UP1A.231005.007/V816.0.15.0.UNQMIXM)"
        P[9] = "Handheld"; P[10] = "Grameenphone"; P[11] = "WIFI"
        P[12] = 1666; P[13] = 750; P[14] = "352"
        P[15] = "ARM64 FP ASIMD AES | 2400 | 8"; P[16] = 5563
        P[17] = "Mali-G57 MC2"; P[18] = "OpenGL ES 3.2 v1.r32p1-01eac0.0a0b917d9265b4c01be9925306306139"
        P[19] = dev_uuid
        P[20] = f"103.{random.randint(4,15)}.{random.randint(1,254)}.{random.randint(1,254)}"
        P[21] = "en"; P[22] = open_id; P[23] = "4"
        P[24] = "Handheld"; P[25] = "Xiaomi 2312DRAABI"; P[26] = "BD"
        P[29] = access_token; P[30] = 1; P[41] = "Grameenphone"; P[42] = "WIFI"
        P[57] = "7428b253defc164018c604a1ebbfebdf"
        P[60] = 109685; P[61] = 58294; P[62] = 797; P[63] = 18000
        P[64] = 58818; P[65] = 109685; P[66] = 58818; P[67] = 109685; P[73] = 2
        P[74] = "/data/app/~~cqQgpdMykLQEM3odipXatw==/com.dts.freefireth-G6e5yOt1dtuXG5Ambhj18g==/lib/arm64"
        P[76] = 1
        P[77] = "b8e0cd5e295eee42f5860d3c86e483dd|/data/app/~~cqQgpdMykLQEM3odipXatw==/com.dts.freefireth-G6e5yOt1dtuXG5Ambhj18g==/base.apk"
        P[78] = 3; P[79] = 2; P[81] = "64"; P[83] = CLIENT_VERSION_CODE
        P[85] = 3; P[86] = "OpenGLES2"; P[87] = 4095; P[88] = 4
        P[90] = "Dhaka"; P[91] = "C"; P[92] = random.randint(5000, 9000); P[93] = "android"
        P[94] = "KqsHT4XbSZhqerDNUhjbS3DxG/4+I62zQU2tZFJN91kBUICAlZ5yujshLKvjlk/KiShfKfis8EeB1PMhFHIodWPncZC4fCHYF3TcTwNj95aWY/S3"
        P[95] = 111207; P[96] = '{"cur_rate":[60,90,120],"support_etc2":false}'
        P[97] = 1; P[98] = 1; P[99] = "4"; P[100] = "4"
        P[102] = _proto({8: 3602980918476556118})
        P[103] = 1; P[104] = 45174; P[105] = 1
        P[106] = "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|a4332cb1c1a84e51dd77441e4856ed5a"
        P[107] = "1.9393e7b8e53e8aeb"
    return _aes_encrypt(_proto(P))


# ==================== BUILD ONE ACCOUNT ====================
def _build_one_fast(region="BD", deadline=None, proxy_url=None):
    if deadline is None:
        deadline = time.monotonic() + 2.0
    if time.monotonic() >= deadline:
        return None
    try:
        sync_ts, sync_time_str = get_server_time()
        uid, password = _try_register_fast(deadline, proxy_url)
        if not uid:
            return None
        tok = _try_token_fast(uid, password, deadline, proxy_url)
        if not tok:
            return None
        name = generate_stylish_name()
        account_id, final_name = _try_major_register_fast(
            tok["open_id"], tok["access_token"], name, sync_ts, deadline, proxy_url
        )
        if not account_id:
            return None
        payload = build_login_payload(
            tok["access_token"], tok["open_id"], sync_time_str, region
        )
        login = _try_major_login_fast(payload, sync_ts, deadline, proxy_url)
        jwt, srv, real_reg, activated = "", "", region, False
        if login:
            jwt = login.get("jwt_token", "")
            srv = login.get("server_url", "")
            real_reg = login.get("region") or region
            if jwt and time.monotonic() < deadline - 0.3:
                activated = _try_get_login_data_fast(
                    payload, srv, jwt, sync_ts, deadline, proxy_url
                )
        if jwt:
            threading.Thread(target=_bg_bio, args=(jwt, srv), daemon=True).start()
        return {
            "nickname": final_name,
            "game_uid": account_id,
            "login_uid": uid,
            "password": password,
            "server": real_reg,
            "activated": activated,
            "jwt_token": jwt,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
    except Exception:
        return None


# ==================== PUBLIC API ====================
def generate_batch(n=4, region="BD", max_seconds=2.5, proxy_url=None, save=False, verbose=False):
    """
    Build n accounts in parallel. Returns list (may be shorter than n if timeout).
    Typical time for 4 accounts: 1.2 - 2.2 seconds on good network.
    """
    t0 = time.monotonic()
    deadline = t0 + max_seconds
    accounts = []
    lock = threading.Lock()
    if verbose:
        print(f"[*] Building {n} accounts (region={region}, budget={max_seconds}s)...")

    def _slot():
        acc = _build_one_fast(region, deadline, proxy_url)
        if acc:
            with lock:
                accounts.append(acc)
            if save:
                try:
                    save_account(acc, region)
                except Exception:
                    pass
            if verbose:
                print(f"[+] {acc['login_uid']}:{acc['password']} | "
                      f"{acc['nickname']} | {acc['server']} | act={acc['activated']}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
        futures = [ex.submit(_slot) for _ in range(n)]
        for f in concurrent.futures.as_completed(futures, timeout=max_seconds + 0.5):
            try:
                f.result(timeout=0.1)
            except Exception:
                pass

    elapsed = time.monotonic() - t0
    if verbose:
        print(f"[✓] {len(accounts)}/{n} accounts in {elapsed:.2f}s")
    return accounts


def launch_batch(n=4, region="BD", callback=None, proxy_url=None, save=False):
    """
    Fire-and-forget. Returns <1ms. Calls callback(accounts) when done (~1-2s).
    """
    def _bg():
        accounts = generate_batch(n=n, region=region, proxy_url=proxy_url, save=save)
        if callback:
            try:
                callback(accounts)
            except Exception:
                pass
    threading.Thread(target=_bg, daemon=True).start()
    return True


# ==================== SAVE ====================
def save_account(acc, region):
    os.makedirs(OUTPUT_FOLDER, exist_ok=True)
    reg_low = str(region or "bd").strip().lower()
    txt = os.path.join(OUTPUT_FOLDER, f"account_{reg_low}.txt")
    js = os.path.join(OUTPUT_FOLDER, f"account_{reg_low}.json")
    uid_pass = os.path.join(OUTPUT_FOLDER, "account_uid_pass.txt")
    with _SAVE_LOCK:
        data = []
        if os.path.exists(js):
            try:
                with open(js, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if not isinstance(data, list):
                    data = []
            except Exception:
                data = []
        data.append(acc)
        with open(js, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        with open(txt, "a", encoding="utf-8") as f:
            f.write(f"Name: {acc['nickname']} | GameUID: {acc['game_uid']} | "
                    f"UID: {acc['login_uid']} | Pass: {acc['password']} | "
                    f"Server: {acc['server']} | Activated: {acc['activated']}\n")
        with open(uid_pass, "a", encoding="utf-8") as f:
            f.write(f"{acc['login_uid']}:{acc['password']}\n")




# ==================== APP.PY INTEGRATION API ====================
_REGION_CITY = {
    "BD": ("Dhaka", "DHA"),
    "IND": ("Coimbatore", "TN"),
    "PK": ("Lahore", "PB"),
    "ID": ("Jakarta", "JK"),
    "SG": ("Singapore", "SG"),
    "BR": ("Sao Paulo", "SP"),
    "TH": ("Bangkok", "BK"),
    "VN": ("Ho Chi Minh", "HC"),
    "CIS": ("Moscow", "MOW"),
    "ME": ("Riyadh", "RIY"),
    "EU": ("Frankfurt", "HE"),
    "NA": ("Los Angeles", "CA"),
    "TW": ("Taipei", "TP"),
}


def _build_login_payload_ex(
    access_token,
    open_id,
    server_time_str,
    region="BD",
    lang_code="en",
    version=None,
    client_ip=None,
    device_id=None,
    for_get_login=False,
):
    reg_up = str(region or "BD").upper()
    gv = str(version or CLIENT_VERSION)
    dev_uuid = str(device_id) if device_id else f"Google|{uuid.uuid4()}"
    P = {}
    if reg_up == "IND":
        P[3] = server_time_str; P[4] = "free fire"; P[5] = 1; P[7] = gv
        P[8] = "Android OS 14 / API-34 (UP1A.231005.007/E156BXXS6AYD4)"
        P[9] = "Handheld"; P[10] = "airtel"; P[11] = "CarrierDataNetwork"
        P[12] = 2340; P[13] = 1080; P[14] = "295"
        P[15] = "ARM64 FP ASIMD AES | 2200 | 8"; P[16] = 5586
        P[17] = "Mali-G57 MC2"; P[18] = "OpenGL ES 3.2 v1.r38p1"
        P[19] = dev_uuid
        P[20] = client_ip or f"27.61.{random.randint(1,254)}.{random.randint(1,254)}"
        P[21] = lang_code or "en"; P[22] = open_id; P[23] = "4"
        P[24] = "Handheld"; P[25] = "samsung SM-A155F"; P[26] = "IND"
        P[29] = access_token; P[30] = 1; P[41] = "airtel"; P[42] = "4G"
        P[57] = "7428b253defc164018c604a1ebbfebdf"
        P[60] = 108009; P[61] = 3859; P[62] = 5023; P[64] = 3987
        P[65] = 108009; P[66] = 3987; P[67] = 108009; P[70] = 4; P[73] = 3
        P[74] = "/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/lib/arm64"
        P[76] = 3
        P[77] = "dd9d4c174e0472d34b7fd34bd5924bc9|/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/base.apk"
        P[78] = 3; P[79] = 2; P[81] = "64"; P[83] = CLIENT_VERSION_CODE
        P[85] = 3; P[86] = "OpenGLES2"; P[87] = 8191; P[88] = 4
        P[90] = "Coimbatore"; P[91] = "TN"; P[92] = random.randint(5000, 9500); P[93] = "android"
        P[94] = "KqsHT54jON6bxITmlrRyOrXWBqKqZ4BoqPzT/mhtriAfRt2dt7gC8pnAJfj11alcEUA5sD8BshSYQhxXT9RFmU6YzcI1FKK4MwxJcF4+kvelPD1H"
        P[95] = 111207; P[96] = '{"cur_rate":null,"support_etc2":false}'
        P[97] = 1; P[99] = "4"; P[100] = "4"; P[102] = _proto({8: 3602980918476556118})
        P[104] = 11921; P[105] = 1
        P[106] = "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|dff941d41e6e3a9e76f05ed71fdc8d87"
        P[107] = "1.6168622e0868ddbd"
    else:
        P[3] = server_time_str; P[4] = "free fire"; P[5] = 1; P[7] = gv
        P[8] = "Android OS 14 / API-34 (UP1A.231005.007/V816.0.15.0.UNQMIXM)"
        P[9] = "Handheld"; P[10] = "Grameenphone"; P[11] = "WIFI"
        P[12] = 1666; P[13] = 750; P[14] = "352"
        P[15] = "ARM64 FP ASIMD AES | 2400 | 8"; P[16] = 5563
        P[17] = "Mali-G57 MC2"; P[18] = "OpenGL ES 3.2 v1.r32p1-01eac0.0a0b917d9265b4c01be9925306306139"
        P[19] = dev_uuid
        P[20] = client_ip or f"103.{random.randint(4,15)}.{random.randint(1,254)}.{random.randint(1,254)}"
        P[21] = lang_code or "en"; P[22] = open_id; P[23] = "4"
        P[24] = "Handheld"; P[25] = "Xiaomi 2312DRAABI"; P[26] = reg_up
        P[29] = access_token; P[30] = 1; P[41] = "Grameenphone"; P[42] = "WIFI"
        P[57] = "7428b253defc164018c604a1ebbfebdf"
        P[60] = 109685; P[61] = 58294; P[62] = 797; P[63] = 18000
        P[64] = 58818; P[65] = 109685; P[66] = 58818; P[67] = 109685; P[73] = 2
        P[74] = "/data/app/~~cqQgpdMykLQEM3odipXatw==/com.dts.freefireth-G6e5yOt1dtuXG5Ambhj18g==/lib/arm64"
        P[76] = 1
        P[77] = "b8e0cd5e295eee42f5860d3c86e483dd|/data/app/~~cqQgpdMykLQEM3odipXatw==/com.dts.freefireth-G6e5yOt1dtuXG5Ambhj18g==/base.apk"
        P[78] = 3; P[79] = 2; P[81] = "64"; P[83] = CLIENT_VERSION_CODE
        P[85] = 3; P[86] = "OpenGLES2"; P[87] = 4095; P[88] = 4
        P[90] = "Dhaka"; P[91] = "C"; P[92] = random.randint(5000, 9000); P[93] = "android"
        P[94] = "KqsHT4XbSZhqerDNUhjbS3DxG/4+I62zQU2tZFJN91kBUICAlZ5yujshLKvjlk/KiShfKfis8EeB1PMhFHIodWPncZC4fCHYF3TcTwNj95aWY/S3"
        P[95] = 111207; P[96] = '{"cur_rate":[60,90,120],"support_etc2":false}'
        P[97] = 1; P[98] = 1; P[99] = "4"; P[100] = "4"
        P[102] = _proto({8: 3602980918476556118})
        P[103] = 1; P[104] = 45174; P[105] = 1
        P[106] = "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|a4332cb1c1a84e51dd77441e4856ed5a"
        P[107] = "1.9393e7b8e53e8aeb"

    if for_get_login:
        city, state = _REGION_CITY.get(reg_up, ("Dhaka", "DHA"))
        P[85] = 1
        P[90] = city
        P[91] = state
        P[99] = "0"

    return _aes_encrypt(_proto(P))


def build_login_and_data_payloads(
    access_token: str,
    open_id: str,
    platform,
    version: str,
    lang_code: str = "en",
    region: str = "BD",
    client_ip: str = None,
    device_id: str = None,
):
    """Return (MajorLogin payload, GetLoginData payload)."""
    _, sync_time_str = get_server_time()
    ver_str = version if isinstance(version, str) and version else CLIENT_VERSION
    major_payload = _build_login_payload_ex(
        access_token, open_id, sync_time_str,
        region=region, lang_code=lang_code, version=ver_str,
        client_ip=client_ip, device_id=device_id, for_get_login=False,
    )
    login_payload = _build_login_payload_ex(
        access_token, open_id, sync_time_str,
        region=region, lang_code=lang_code, version=ver_str,
        client_ip=client_ip, device_id=device_id, for_get_login=True,
    )
    return major_payload, login_payload


class REI_gen:
    """Real synchronous/blocking parallel guest account generator for REI BR RANK GLORY."""

    @staticmethod
    def generate_batch(
        count: int,
        region: str,
        prefix: str = "REI",
        active_mode: bool = True,
        callback=None,
    ) -> list:
        count = max(1, int(count))
        reg_up = str(region or "BD").upper()
        lock = threading.Lock()
        stop_event = threading.Event()
        accounts = []
        batch_deadline = time.monotonic() + 5.0
        pool_size = min(max(count * 3, 10), 16)

        def _cb(msg):
            if callback:
                try:
                    with lock:
                        callback(msg)
                except Exception:
                    pass

        def _build_slot(slot_idx):
            while not stop_event.is_set() and time.monotonic() < batch_deadline:
                try:
                    sync_ts, sync_time_str = get_server_time()
                    uid, password = _try_register_fast(batch_deadline)
                    if not uid or stop_event.is_set():
                        continue

                    tok = _try_token_fast(uid, password, batch_deadline)
                    if not tok or stop_event.is_set():
                        continue
                    open_id = tok["open_id"]
                    access_token = tok["access_token"]

                    name = generate_stylish_name(prefix or "REI")
                    account_id, final_name = _try_major_register_fast(
                        open_id, access_token, name, sync_ts, batch_deadline
                    )
                    if not account_id or stop_event.is_set():
                        continue

                    major_payload = _build_login_payload_ex(
                        access_token, open_id, sync_time_str,
                        region=reg_up, for_get_login=False,
                    )
                    login = _try_major_login_fast(major_payload, sync_ts, batch_deadline)
                    if not (login and login.get("jwt_token")) or stop_event.is_set():
                        continue

                    jwt_token = login["jwt_token"]
                    server_url = login.get("server_url", "") or ""
                    real_reg = login.get("region") or reg_up
                    aes_ak = login.get("aes_ak", xK)
                    iv_i = login.get("iv_i", xV)
                    server_time = int(login.get("server_time") or sync_ts)

                    gl_ok = False
                    func_addrs = ""
                    info_addrs = ""
                    if active_mode:
                        if not server_url:
                            continue
                        gl_payload = _build_login_payload_ex(
                            access_token, open_id, sync_time_str,
                            region=reg_up, for_get_login=True,
                        )
                        gl_ok, func_addrs, info_addrs = _try_get_login_data_detail(
                            gl_payload, server_url, jwt_token, sync_ts, batch_deadline
                        )
                        if not gl_ok:
                            continue

                    if stop_event.is_set():
                        return None

                    if jwt_token:
                        threading.Thread(
                            target=_bg_bio, args=(jwt_token, server_url), daemon=True
                        ).start()

                    return {
                        "uid": str(uid),
                        "password": str(password),
                        "account_id": str(account_id),
                        "name": final_name,
                        "nickname": final_name,
                        "jwt_token": jwt_token,
                        "token": jwt_token,
                        "server_url": server_url,
                        "functional_addrs": func_addrs,
                        "informational_addrs": info_addrs,
                        "server_time": server_time,
                        "aes_ak": aes_ak.hex() if isinstance(aes_ak, (bytes, bytearray)) else str(aes_ak),
                        "iv_i": iv_i.hex() if isinstance(iv_i, (bytes, bytearray)) else str(iv_i),
                        "level": 2 if (active_mode and gl_ok) else 1,
                        "exp": 48 if (active_mode and gl_ok) else 0,
                        "likes": 0,
                        "access_token": access_token,
                        "open_id": open_id,
                        "region": real_reg,
                        "status": "registered",
                        "get_login": "ok" if gl_ok else "skip",
                        "game_version": CLIENT_VERSION,
                        "thread_id": slot_idx + 1,
                        "simulated": False,
                    }
                except Exception:
                    if time.monotonic() >= batch_deadline or stop_event.is_set():
                        break
                    time.sleep(0.05)
            return None

        _cb(f"[REI_gen] Generating {count} real accounts (Region: {reg_up})...")
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=pool_size)
        try:
            futures = [ex.submit(_build_slot, i) for i in range(pool_size)]
            rem = max(0.1, batch_deadline - time.monotonic())
            for fut in concurrent.futures.as_completed(futures, timeout=rem):
                try:
                    acc = fut.result()
                except Exception:
                    acc = None
                if not acc:
                    continue
                with lock:
                    if len(accounts) >= count:
                        stop_event.set()
                        break
                    accounts.append(acc)
                    cur = len(accounts)
                    if cur >= count:
                        stop_event.set()
                _cb(
                    f"[REI_gen] {cur}/{count} generated | UID: {acc['uid']} | "
                    f"Nick: {acc['name']} | Lv.{acc['level']}"
                )
                if cur >= count:
                    break
        except concurrent.futures.TimeoutError:
            stop_event.set()
        finally:
            stop_event.set()
            ex.shutdown(wait=False, cancel_futures=True)

        _cb(f"[REI_gen] Completed {len(accounts)}/{count} real accounts")
        return accounts


# ==================== STANDALONE ====================
if __name__ == "__main__":
    print("=" * 60)
    print("SIAM FAST GEN — 4 accounts per launch (NO PASSWORD)")
    print(f"Auto bio: {BIO_TEXT!r}")
    print("=" * 60)
    t0 = time.monotonic()
    result = generate_batch(4, region="BD", max_seconds=2.5, save=True, verbose=True)
    dt = time.monotonic() - t0
    print("=" * 60)
    print(f"Got {len(result)} account(s) in {dt:.2f}s")
    print("=" * 60)
    for i, a in enumerate(result, 1):
        print(f"[{i}] {a['login_uid']}:{a['password']}")
        print(f"    Nick: {a['nickname']} | UID: {a['game_uid']} | "
              f"Server: {a['server']} | Activated: {a['activated']}")