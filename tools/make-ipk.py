#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把本仓库组装成 OpenWrt .ipk（不需要 OpenWrt SDK）。

用法:
    python3 tools/make-ipk.py --arch x86_64 --version 1.0.1-r218 [--out dist]

数据来源全部是仓库内已有内容：
    netsanitizer/files/          -> /
    luci-app-netsanitizer/root/  -> /
    luci-app-netsanitizer/htdocs/luci-static/ -> /www/luci-static/
再把 /usr/bin 下的 netsanitizerd-full(.a/.b) 软链与 A/B 槽补齐。
"""
import argparse
import hashlib
import io
import os
import re
import shutil
import tarfile
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "netsanitizer")
LUCI = os.path.join(ROOT, "luci-app-netsanitizer")

CONFFILES = """\
/etc/config/netsanitizer
/etc/config/netsanitizer_guard
/etc/netsanitizer/passthrough.list
/etc/netsanitizer/decrypt.list
/etc/netsanitizer/go-decrypt.list
/etc/netsanitizer/sni_block.txt
/etc/netsanitizer/media-fingerprints.jsonl
/etc/netsanitizer/rules.d/50-doh.txt
/etc/netsanitizer/rules.d/99-ad-gaps.txt
/etc/netsanitizer/rules.d/99-infra-allow.txt
/etc/netsanitizer/rules.d/99-hongguo.txt
"""

DEPENDS = "libc, ca-bundle, ip-full, kmod-nft-tproxy, nftables-json, openssl-util, zoneinfo-core"

POSTINST = """#!/bin/sh
# NetSanitizer %(ver)s
if [ -z "${IPKG_INSTROOT}" ]; then
	/etc/init.d/netsanitizer enable >/dev/null 2>&1
	/etc/init.d/netsanitizer-guard enable >/dev/null 2>&1
	mkdir -p /etc/netsanitizer
	echo "%(ver)s" > /etc/netsanitizer/version
	echo "%(commit)s" > /etc/netsanitizer/build_commit
	echo "%(buildtime)s" > /etc/netsanitizer/build_time
	/etc/init.d/netsanitizer restart >/dev/null 2>&1
fi
exit 0
"""

POSTRM = """#!/bin/sh
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
	[ -x /etc/init.d/netsanitizer ] && /etc/init.d/netsanitizer stop >/dev/null 2>&1
	[ -x /etc/init.d/netsanitizer-guard ] && /etc/init.d/netsanitizer-guard stop >/dev/null 2>&1
	rm -f /etc/rc.d/*netsanitizer*
	rm -rf /tmp/netsanitizer* /var/run/netsanitizer* /var/log/netsanitizer*
fi
exit 0
"""

EXEC_PATH_HINTS = ("/usr/bin/", "/usr/sbin/", "/etc/init.d/", "/usr/libexec/",
                   "/etc/uci-defaults/", "/etc/hotplug.d/", "/usr/share/rpcd/")

# 安装包里需要建的软链（Windows 上没权限建符号链接，直接在 tar 里写链接条目）
SYMLINKS = {"./usr/bin/netsanitizerd-full": "/usr/bin/netsanitizerd"}


def read_version():
    mk = os.path.join(PKG, "Makefile")
    if not os.path.exists(mk):
        return "1.0.1-r1"
    txt = open(mk, "r", encoding="utf-8").read()
    v = re.search(r"PKG_VERSION:=\s*(\S+)", txt)
    r = re.search(r"PKG_RELEASE:=\s*(\S+)", txt)
    if v and r:
        return "%s-r%s" % (v.group(1), r.group(1))
    return "1.0.1-r1"


def copytree(src, dst, skip_names=()):
    if not os.path.isdir(src):
        return
    for base, dirs, files in os.walk(src):
        dirs.sort()
        rel = os.path.relpath(base, src)
        target = dst if rel == "." else os.path.join(dst, rel)
        os.makedirs(target, exist_ok=True)
        for fn in sorted(files):
            if fn in skip_names or ".bak" in fn:
                continue
            shutil.copy2(os.path.join(base, fn), os.path.join(target, fn))


def build_tree(stage, version):
    copytree(os.path.join(PKG, "files"), stage)
    copytree(os.path.join(LUCI, "root"), stage)
    copytree(os.path.join(LUCI, "htdocs", "luci-static"), os.path.join(stage, "www", "luci-static"))

    b = os.path.join(stage, "usr", "bin")
    main = os.path.join(b, "netsanitizerd")
    if os.path.exists(main):
        if not os.path.exists(os.path.join(b, "netsanitizerd-full.a")):
            shutil.copy2(main, os.path.join(b, "netsanitizerd-full.a"))
        shutil.copy2(main, os.path.join(b, "netsanitizerd-full.b"))

    keep = os.path.join(stage, "lib", "upgrade", "keep.d")
    os.makedirs(keep, exist_ok=True)
    with open(os.path.join(keep, "netsanitizer"), "w", newline="\n") as f:
        f.write("/etc/netsanitizer/\n")

    for d in ("certs", "cache", "rules.d", "snapshots", "yara/core", "yara/user"):
        os.makedirs(os.path.join(stage, "etc", "netsanitizer", d), exist_ok=True)

    # 前端缓存版本戳：三处必须同源，否则设置页会一直提示「界面资源有更新」
    #   1) /www/luci-static/resources/view/netsanitizer/ui-build.txt  —— 服务端上报的构建号
    #   2) 视图 JS 里的 var UI_BUILD = '...'                          —— 前端自报的构建号
    #   3) /usr/share/luci/menu.d 的 action.version                    ——— 决定浏览器缓存键
    # 时间戳精确到分钟，每次打包都会变，保证浏览器一定会换缓存。
    ui_build = time.strftime("%Y%m%d-%H%M")
    if os.environ.get("NETSANITIZER_UI_BUILD"):
        ui_build = os.environ["NETSANITIZER_UI_BUILD"].strip()
    view_dir = os.path.join(stage, "www", "luci-static", "resources", "view", "netsanitizer")
    if os.path.isdir(view_dir):
        ub = os.path.join(view_dir, "ui-build.txt")
        with open(ub, "w", newline="\n") as f:
            f.write(ui_build + "\n")
        for fn in sorted(os.listdir(view_dir)):
            if not fn.endswith(".js"):
                continue
            fp = os.path.join(view_dir, fn)
            src = open(fp, "r", encoding="utf-8").read()
            new = re.sub(r"var UI_BUILD = '[^']*';", "var UI_BUILD = '%s';" % ui_build, src)
            if new != src:
                open(fp, "w", encoding="utf-8", newline="\n").write(new)
                print("ui-build: %s -> %s" % (fn, ui_build))

    stamp = version.split("-")[0].replace(".", "") + "-" + ui_build.replace("-", "")
    menu = os.path.join(stage, "usr", "share", "luci", "menu.d", "luci-app-netsanitizer.json")
    if os.path.exists(menu):
        txt = open(menu, "r", encoding="utf-8").read()
        txt = re.sub(r'"version":\s*"[^"]*"', '"version": "%s"' % stamp, txt)
        open(menu, "w", encoding="utf-8", newline="\n").write(txt)


MANIFEST_PREFIXES = (
    "/usr/bin/",
    "/usr/libexec/",
    "/usr/share/rpcd/",
    "/usr/share/luci/",
    "/www/luci-static/",
    "/etc/init.d/",
    "/etc/hotplug.d/",
    "/etc/uci-defaults/",
    "/lib/upgrade/keep.d/",
)
MANIFEST_SELF = "/etc/netsanitizer/package-files.lst"


def overlay_bins(stage, srcdir):
    """用外部目录里的同名文件覆盖 /usr/bin 下的二进制（多架构构建用）。

    仓库内 netsanitizer/files/usr/bin 放的是 x86_64 产物，构建 aarch64 时由
    --bins 指向该架构的构建目录；只覆盖包内已存在的文件名，未列出的脚本不动。
    """
    if not srcdir:
        return 0
    if not os.path.isdir(srcdir):
        raise SystemExit("找不到 --bins 目录: %s" % srcdir)
    b = os.path.join(stage, "usr", "bin")
    n = 0
    for fn in sorted(os.listdir(srcdir)):
        src = os.path.join(srcdir, fn)
        if not os.path.isfile(src):
            continue
        dst = os.path.join(b, fn)
        if not os.path.exists(dst):
            print("overlay: 跳过 %s（不在包内文件清单）" % fn)
            continue
        shutil.copy2(src, dst)
        os.chmod(dst, 0o755)
        n += 1
    # A/B 槽必须与主程序同源，覆盖后统一按主程序重写，避免出现「主程序 arm64、槽还是 x86」
    main = os.path.join(b, "netsanitizerd")
    if os.path.exists(main):
        for slot in ("netsanitizerd-full.a", "netsanitizerd-full.b"):
            shutil.copy2(main, os.path.join(b, slot))
            os.chmod(os.path.join(b, slot), 0o755)
    print("overlay: %d 个二进制来自 %s" % (n, srcdir))
    return n


def write_file_manifest(stage):
    """生成部署自检用的文件清单（只收程序与前端，配置和规则数据不参与）。

    /etc/config/* 与 /etc/netsanitizer 下的数据是允许用户改的（conffile、订阅、
    手工规则），把它们写进清单只会让自检天天报“被替换”，所以一律排除。
    格式：每行「绝对路径 \t 字节数 \t md5」，符号链接的字节数与 md5 都写 "-"。
    """
    lines = []
    for base, dirs, files in os.walk(stage):
        dirs.sort()
        for fn in sorted(files):
            fp = os.path.join(base, fn)
            rel = "/" + os.path.relpath(fp, stage).replace(os.sep, "/")
            if rel == MANIFEST_SELF:
                continue
            if not rel.startswith(MANIFEST_PREFIXES):
                continue
            if rel.endswith("/ui-build.txt"):
                # 前端构建戳，随 UI 同步脚本变化，不作为内容校验对象
                lines.append("%s\t-\t-" % rel)
                continue
            if rel.startswith("/usr/share/luci/menu.d/"):
                # 打包时会把 action.version 重写成构建时戳，内容 hash 与仓库不可比，
                # 因此这类文件只校验“存在”，不校验大小与 md5。
                lines.append("%s\t-\t-" % rel)
                continue
            if os.path.islink(fp):
                lines.append("%s\t-\t-" % rel)
                continue
            with open(fp, "rb") as f:
                md5 = hashlib.md5(f.read()).hexdigest()
            lines.append("%s\t%d\t%s" % (rel, os.path.getsize(fp), md5))

    # 包内 netsanitizerd-full 是 netsanitizerd 的软链，但现场部署常把它做成独立副本；
    # 两者内容必须相同，这里补一条同样的期望值，避免软链/副本两种形态被误报“多出”。
    main = "/usr/bin/netsanitizerd"
    full = "/usr/bin/netsanitizerd-full"
    ent = [ln for ln in lines if ln.startswith(main + "\t")]
    if ent and not any(ln.startswith(full + "\t") for ln in lines):
        lines.append(full + ent[0][len(main):])
    out = os.path.join(stage, "etc", "netsanitizer", "package-files.lst")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", newline="\n") as f:
        f.write("\n".join(sorted(lines)) + "\n")
    print("manifest: %d 个程序/前端文件写入 %s" % (len(lines), MANIFEST_SELF))
    return len(lines)


def add_tree(tf, root):
    for base, dirs, files in os.walk(root):
        dirs.sort()
        rel = os.path.relpath(base, root)
        arc = "./" if rel == "." else "./" + rel.replace(os.sep, "/") + "/"
        ti = tarfile.TarInfo(arc)
        ti.type = tarfile.DIRTYPE
        ti.mode = 0o755
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = "root"
        ti.mtime = 1700000000
        tf.addfile(ti)
        for fn in sorted(files):
            fp = os.path.join(base, fn)
            arcname = arc + fn
            if os.path.islink(fp):
                ti = tarfile.TarInfo(arcname)
                ti.type = tarfile.SYMTYPE
                ti.linkname = os.readlink(fp)
                ti.mode = 0o777
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = "root"
                ti.mtime = 1700000000
                tf.addfile(ti)
                continue
            path = fp.replace("\\", "/")
            exec_bit = any(h in path for h in EXEC_PATH_HINTS)
            ti = tarfile.TarInfo(arcname)
            ti.size = os.path.getsize(fp)
            ti.mode = 0o755 if exec_bit else 0o644
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            ti.mtime = 1700000000
            with open(fp, "rb") as f:
                tf.addfile(ti, f)

    for arcname, target in sorted(SYMLINKS.items()):
        ti = tarfile.TarInfo(arcname)
        ti.type = tarfile.SYMTYPE
        ti.linkname = target
        ti.mode = 0o777
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = "root"
        ti.mtime = 1700000000
        tf.addfile(ti)


def make_ipk(stage, version, arch, outdir):
    os.makedirs(outdir, exist_ok=True)
    name = "netsanitizer_%s_%s.ipk" % (version, arch)
    outpath = os.path.join(outdir, name)

    size_kb = sum(os.path.getsize(os.path.join(dp, f))
                  for dp, _, fs in os.walk(stage) for f in fs
                  if os.path.isfile(os.path.join(dp, f)) and not os.path.islink(os.path.join(dp, f))) // 1024

    cbuf = io.BytesIO()
    with tarfile.open(fileobj=cbuf, mode="w:gz") as ct:
        def addstr(n, data, mode=0o644):
            d = data.encode()
            ti = tarfile.TarInfo(n)
            ti.size = len(d)
            ti.mode = mode
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            ti.mtime = 1700000000
            ct.addfile(ti, io.BytesIO(d))

        control = (
            "Package: netsanitizer\n"
            "Version: %s\n"
            "Depends: %s\n"
            "Source: https://github.com/lff2009/NetSanitizer\n"
            "SourceName: netsanitizer\n"
            "License: MIT\n"
            "Section: net\n"
            "SourceDateEpoch: %d\n"
            "Architecture: %s\n"
            "Installed-Size: %d\n"
            "Description: NetSanitizer - OpenWrt router-level ad and threat sanitizer with\n"
            " DNS cleaning, TLS edge filtering, DOM sanitizing, semantic JSON filtering,\n"
            " DFI flow scoring, IPS/YARA sidecars and LuCI management.\n"
        ) % (version, DEPENDS, int(time.time()), arch, size_kb)
        addstr("control", control)
        addstr("conffiles", CONFFILES)
        addstr("postinst", POSTINST % {"ver": version,
                                       "commit": "release-" + version,
                                       "buildtime": time.strftime("%Y-%m-%d %H:%M:%S")}, 0o755)
        addstr("postrm", POSTRM, 0o755)

    dbuf = io.BytesIO()
    with tarfile.open(fileobj=dbuf, mode="w:gz") as dt:
        add_tree(dt, stage)

    with tarfile.open(outpath, "w:gz") as outer:
        for n, data in (("./debian-binary", b"2.0\n"),
                        ("./control.tar.gz", cbuf.getvalue()),
                        ("./data.tar.gz", dbuf.getvalue())):
            ti = tarfile.TarInfo(n)
            ti.size = len(data)
            ti.mode = 0o644
            ti.mtime = 1700000000
            outer.addfile(ti, io.BytesIO(data))

    h = hashlib.sha256(open(outpath, "rb").read()).hexdigest()
    with open(outpath + ".sha256", "w", newline="\n") as f:
        f.write("%s  %s\n" % (h, name))
    print("ipk: %s  %.2f MB" % (outpath, os.path.getsize(outpath) / 1024 / 1024))
    print("sha256: %s" % h)
    return outpath


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", default="x86_64")
    ap.add_argument("--version", default=None)
    ap.add_argument("--bins", default=None,
                    help="该架构的二进制目录，同名覆盖 /usr/bin（如 build/arm64）")
    ap.add_argument("--out", default=os.path.join(ROOT, "dist"))
    args = ap.parse_args()
    version = args.version or read_version()
    stage = tempfile.mkdtemp(prefix="nsz-ipk-")
    try:
        build_tree(stage, version)
        overlay_bins(stage, args.bins)
        write_file_manifest(stage)
        make_ipk(stage, version, args.arch, args.out)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


if __name__ == "__main__":
    main()
