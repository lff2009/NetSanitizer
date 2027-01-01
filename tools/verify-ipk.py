# 校验 ipk：control 字段 + data.tar.gz 内 ELF 架构
import io, sys, tarfile, struct

path = sys.argv[1]
ipk = tarfile.open(path, "r:gz")
ctrl = ipk.extractfile("./control.tar.gz").read()
data = ipk.extractfile("./data.tar.gz").read()
ct = tarfile.open(fileobj=io.BytesIO(ctrl), mode="r:gz")
print("== control ==")
lines = ct.extractfile("control").read().decode().splitlines()
for ln in lines:
    if ln.split(":")[0] in ("Package", "Version", "Architecture", "Installed-Size", "Depends"):
        print("  " + ln)

dt = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
MACH = {0xB7: "aarch64", 0x3E: "x86_64", 0x28: "arm"}
bad, ok, scripts, links = [], 0, 0, 0
for m in dt.getmembers():
    if m.issym():
        links += 1
        continue
    if not m.isfile():
        continue
    f = dt.extractfile(m)
    head = f.read(20)
    if head[:4] == b"\x7fELF":
        mach = struct.unpack("<H", head[18:20])[0]
        name = MACH.get(mach, "0x%X" % mach)
        if name != "aarch64":
            bad.append("%s -> %s" % (m.name, name))
        else:
            ok += 1
    else:
        scripts += 1
print("== data ==")
print("  ELF(aarch64)=%d  script=%d  symlink=%d" % (ok, scripts, links))
print("  symlinks: " + ", ".join("%s->%s" % (m.linkname and m.name or m.name, m.linkname) for m in dt.getmembers() if m.issym()))
print("  错架 ELF: %d %s" % (len(bad), bad[:5]))
print("  RESULT:", "PASS" if (not bad and ok >= 19) else "FAIL")
