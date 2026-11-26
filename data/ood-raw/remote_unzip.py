"""Stream-extract selected entries from a remote zip via HTTP Range requests.

Only the central directory and the needed entry bodies are fetched, then each
entry is inflated on the fly. Requires: stdlib only, python3.6+.
"""
import struct, sys, urllib.request, zlib

URL = sys.argv[1]
OUT = sys.argv[2]  # comma-separated entry names to extract

req = urllib.request.Request(URL)
size = int(urllib.request.urlopen(req, timeout=60).headers["Content-Length"])

# --- central directory ---
req = urllib.request.Request(URL, headers={"Range": f"bytes={size-1024}-{size-1}"})
tail = urllib.request.urlopen(req, timeout=60).read()
k = tail.rfind(b"PK\x06\x06")
if k < 0:
    raise SystemExit("zip64 EOCD not found")
rec = tail[k:]
cd_size = struct.unpack("<Q", rec[40:48])[0]
cd_off = struct.unpack("<Q", rec[48:56])[0]
req = urllib.request.Request(URL, headers={"Range": f"bytes={cd_off}-{cd_off+cd_size-1}"})
cd = urllib.request.urlopen(req, timeout=120).read()

want = [w for w in OUT.split(",")]
entries = {}
pos = 0
while pos < len(cd):
    if cd[pos:pos+4] != b"PK\x01\x02":
        break
    method, = struct.unpack("<H", cd[pos+10:pos+12])
    csize = struct.unpack("<I", cd[pos+20:pos+24])[0]
    usize = struct.unpack("<I", cd[pos+24:pos+28])[0]
    nlen, elen, clen = (struct.unpack("<H", cd[pos+28:pos+30])[0],
                        struct.unpack("<H", cd[pos+30:pos+32])[0],
                        struct.unpack("<H", cd[pos+32:pos+34])[0])
    name = cd[pos+46:pos+46+nlen].decode("utf8", "replace")
    lho = struct.unpack("<I", cd[pos+42:pos+46])[0]
    extra = cd[pos+46+nlen:pos+46+nlen+elen]
    p = 0
    need = []
    if usize == 0xFFFFFFFF: need.append("u")
    if csize == 0xFFFFFFFF: need.append("c")
    if lho == 0xFFFFFFFF: need.append("o")
    while p + 4 <= len(extra) and need:
        hid, hsz = struct.unpack("<HH", extra[p:p+4])
        if hid == 1:
            body = extra[p+4:p+4+hsz]
            off = 0
            vals = []
            while off + 8 <= len(body):
                vals.append(struct.unpack("<Q", body[off:off+8])[0])
                off += 8
            # zip64 fields appear in this order, but only for members that
            # were 0xFFFFFFFF in the fixed-size header.
            order = [("u" if usize == 0xFFFFFFFF else None),
                     ("c" if csize == 0xFFFFFFFF else None),
                     ("o" if lho == 0xFFFFFFFF else None)]
            vi = 0
            for key in order:
                if key and vi < len(vals):
                    v = vals[vi]
                    vi += 1
                    if key == "u": usize = v
                    elif key == "c": csize = v
                    else: lho = v
            break
        p += 4 + hsz
    if name in want:
        entries[name] = (lho, csize, method)
    pos += 46 + nlen + elen + clen

for name in want:
    if name not in entries:
        print(f"MISSING {name}", flush=True)
        continue
    lho, csize, method = entries[name]
    req = urllib.request.Request(URL, headers={"Range": f"bytes={lho}-{lho+30}"})
    lh = urllib.request.urlopen(req, timeout=60).read()
    h_nlen, h_elen = struct.unpack("<H", lh[26:28])[0], struct.unpack("<H", lh[28:30])[0]
    data_start = lho + 30 + h_nlen + h_elen
    print(f"extracting {name}: data {data_start}..{data_start+csize} ({csize/1e6:.0f} MB)", flush=True)
    req = urllib.request.Request(URL, headers={"Range": f"bytes={data_start}-{data_start+csize-1}"})
    stream = urllib.request.urlopen(req, timeout=600)
    dec = zlib.decompressobj(-15) if method == 8 else None
    written = 0
    with open(f"ood-raw/{name}", "wb") as f:
        while True:
            chunk = stream.read(1 << 20)
            if not chunk:
                break
            data = dec.decompress(chunk) if dec else chunk
            if data:
                f.write(data)
                written += len(data)
    print(f"DONE {name}: {written} bytes", flush=True)
print("ALL-DONE", flush=True)
