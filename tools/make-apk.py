#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把已打好的 OpenWrt .ipk 转成**签名的 apk 包**（apk-tools v3 格式，无需 OpenWrt SDK）。

用法:
    python3 tools/make-apk.py --ipk dist/netsanitizer_1.0.1-r223_x86_64.ipk \
        --out dist/netsanitizer-1.0.1-r223.apk --sign-key ~/.netsanitizer-keys/netsanitizer.rsa

    # 首次使用先生成签名密钥（2048 位 RSA，私钥权限 600）
    python3 tools/make-apk.py --gen-key ~/.netsanitizer-keys

可选环境变量:
    APK_STATIC  apk-tools 3 的静态可执行文件路径。默认依次找:
                ./apk.static、/tmp/apkstatic/sbin/apk.static、PATH 里的 apk
                （apk-tools 必须是 3.x，`apk --version` 会打印版本）

说明:
  * 只复用 .ipk 里的 control 元数据与 data.tar.gz 文件树，不做二次编译，
    所以 ipk 与 apk 的内容一定一致。
  * 输出是 apk-tools v3（ADB 头）包，由 `apk mkpkg --sign-key` 生成，带 RSA 签名；
    使用者把对应公钥 `<keyname>.rsa.pub` 放进 /etc/apk/keys/ 后 `apk verify` 即为 OK，
    安装不需要 --allow-untrusted。
  * ipk 的 postinst 会被改写成包的 `.post-install` 脚本，并在脚本里保留
    “只在真实根、且 /etc/init.d/netsanitizer 存在时才重启服务”的保护。
  * apk 没有 conffile 概念，重装会用包内默认配置覆盖 /etc/config/netsanitizer*，
    升级前请自行备份。
"""
import argparse
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG_NAME = "netsanitizer"

# control 字段 -> mkpkg --info 键
INFO_MAP = {
    "Package": "name",
    "Version": "version",
    "Architecture": "arch",
    "License": "license",
    "Homepage": "url",
    "Source": "origin",
    "Maintainer": "maintainer",
    "Description": "description",
}

APK_ARCH_ALIASES = {
    "amd64": "x86_64",
    "arm64": "aarch64",
    "aarch64_generic": "aarch64",
    "aarch64_cortex-a53": "aarch64",
    "armhf": "armv7",
    "i386": "x86",
}


def find_apk_static(explicit=None):
    candidates = []
    if explicit:
        candidates.append(explicit)
    if os.environ.get("APK_STATIC"):
        candidates.append(os.environ["APK_STATIC"])
    candidates += [
        os.path.join(ROOT, "apk.static"),
        "/tmp/apkstatic/sbin/apk.static",
        shutil.which("apk") or "",
    ]
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    raise SystemExit(
        "找不到 apk-tools 3 的可执行文件。请下载 apk-tools-static 后解出 sbin/apk.static，"
        "或设置 APK_STATIC=<路径>。\n"
        "  Alpine 源示例: https://dl-cdn.alpinelinux.org/alpine/latest-stable/main/x86_64/apk-tools-static-<ver>.apk"
    )


def read_control(ipk_path):
    """解析 ipk 的 control.tar.gz 里的 control / postinst / conffiles。"""
    fields, postinst, conffiles = {}, "", []
    with tarfile.open(ipk_path, "r:gz") as outer:
        members = {os.path.basename(m.name): m for m in outer.getmembers()}
        if "control.tar.gz" not in members:
            raise SystemExit("ipk 内缺少 control.tar.gz")
        data = outer.extractfile(members["control.tar.gz"]).read()
    import io

    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as ctl:
        names = {os.path.basename(m.name): m for m in ctl.getmembers()}
        text = ctl.extractfile(names["control"]).read().decode("utf-8", "replace")
        if "postinst" in names:
            postinst = ctl.extractfile(names["postinst"]).read().decode("utf-8", "replace")
        if "conffiles" in names:
            conffiles = [
                ln.strip()
                for ln in ctl.extractfile(names["conffiles"]).read().decode("utf-8", "replace").splitlines()
                if ln.strip()
            ]
    key = None
    for line in text.splitlines():
        if line.startswith(" ") and key:
            fields[key] += " " + line.strip()
        elif ":" in line:
            key, _, val = line.partition(":")
            key = key.strip()
            fields[key] = val.strip()
    return fields, postinst, conffiles


def apk_post_install(postinst):
    """把 opkg 的 postinst 改写成 apk 的 .post-install。"""
    body = []
    if postinst.strip():
        for line in postinst.splitlines():
            if line.strip().startswith("#!"):
                continue
            if line.strip().lstrip("\t ").startswith("exit "):
                continue
            body.append(line)
    script = ["#!/bin/sh", "# apk post-install（由 tools/make-apk.py 从 ipk 的 postinst 生成）"]
    script.append("[ -x /etc/init.d/netsanitizer ] || exit 0")
    script += [ln for ln in body if ln.strip()]
    script.append("exit 0")
    return "\n".join(script) + "\n"


def gen_key(dirpath):
    os.makedirs(dirpath, exist_ok=True)
    os.chmod(dirpath, 0o700)
    key = os.path.join(dirpath, PKG_NAME + ".rsa")
    pub = key + ".pub"
    if os.path.exists(key):
        raise SystemExit("密钥已存在: %s" % key)
    subprocess.run(["openssl", "genrsa", "-out", key, "2048"], check=True)
    os.chmod(key, 0o600)
    subprocess.run(["openssl", "rsa", "-in", key, "-pubout", "-out", pub],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("私钥: %s\n公钥: %s" % (key, pub))
    print("把公钥改名为 %s.rsa.pub 后放到设备 /etc/apk/keys/ 即可免 --allow-untrusted。" % PKG_NAME)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen-key", metavar="DIR", help="生成签名密钥到目录后退出")
    ap.add_argument("--ipk", default=os.path.join(ROOT, "dist", "netsanitizer_1.0.1-r223_x86_64.ipk"))
    ap.add_argument("--out", default="", help="输出 apk 路径，默认 dist/<name>-<ver>.apk")
    ap.add_argument("--sign-key", dest="sign_key", default="",
                    help="签名私钥（<keyname>.rsa）。不传则生成未签名包，仅调试用")
    ap.add_argument("--apk-tools", dest="apk_tools", default="", help="apk-tools 3 可执行文件路径")
    ap.add_argument("--files", default="", help="直接指定文件树目录（默认从 ipk 的 data.tar.gz 解出）")
    args = ap.parse_args()

    if args.gen_key:
        gen_key(os.path.abspath(args.gen_key))
        return

    apk = find_apk_static(args.apk_tools or None)
    ver_line = subprocess.run([apk, "--version"], capture_output=True, text=True).stdout.strip()
    print("apk-tools: %s" % ver_line)

    if not os.path.isfile(args.ipk):
        raise SystemExit("找不到 ipk: %s" % args.ipk)
    fields, postinst, conffiles = read_control(args.ipk)
    version = fields.get("Version", "")
    arch = APK_ARCH_ALIASES.get(fields.get("Architecture", "x86_64"), fields.get("Architecture", "x86_64"))
    out = args.out or os.path.join(ROOT, "dist", "%s-%s.apk" % (PKG_NAME, version))

    tmp = tempfile.mkdtemp(prefix="ns-apk-")
    try:
        tree = args.files or os.path.join(tmp, "tree")
        if not args.files:
            os.makedirs(tree, exist_ok=True)
            with tarfile.open(args.ipk, "r:gz") as outer:
                members = {os.path.basename(m.name): m for m in outer.getmembers()}
                data_bytes = outer.extractfile(members["data.tar.gz"]).read()
            import io

            with tarfile.open(fileobj=io.BytesIO(data_bytes), mode="r:gz") as dtar:
                # 保持 ./ 前缀无关：解到 tree 顶层
                # 包内 /usr/bin/netsanitizerd-full 是指向绝对路径的符号链接，
                # Python 3.12+ 的 filter="data" 会以 AbsoluteLinkError 拒绝，故用 fully_trusted
                # （输入是我们自己刚打出来的 ipk，内容可信）
                dtar.extractall(tree, filter="fully_trusted")
            post = os.path.join(tree, ".post-install")
            with open(post, "w", encoding="utf-8", newline="\n") as f:
                f.write(apk_post_install(postinst))
            os.chmod(post, 0o755)
            print("文件树: %s（%d 个文件）" % (tree, sum(len(fs) for _, _, fs in os.walk(tree))))

        cmd = [
            apk, "mkpkg",
            "--info", "name:" + fields.get("Package", PKG_NAME),
            "--info", "version:" + version,
            "--info", "arch:" + arch,
            "--info", "license:" + fields.get("License", "MIT"),
            "--info", "origin:" + fields.get("Source", PKG_NAME),
            "--info", "url:" + fields.get("Homepage", "https://github.com/lff2009/NetSanitizer"),
            "--info", "maintainer:" + fields.get("Maintainer", "NetSanitizer contributors"),
            "--info", "description:" + fields.get("Description", PKG_NAME),
            "--files", tree,
            "--output", out,
        ]
        depends = fields.get("Depends", "")
        # ipk 的 Depends 里 libc 由 apk 自己处理，去掉它避免无人提供
        deps = [d.strip() for d in depends.split(",") if d.strip() and d.strip() != "libc"]
        if deps:
            cmd[2:2] = ["--info", "depends:" + " ".join(deps)]
        if args.sign_key:
            cmd += ["--sign-key", os.path.abspath(args.sign_key)]
        print("生成: %s" % " ".join(cmd[:6]) + " ...")
        subprocess.run(cmd, check=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    size = os.path.getsize(out)
    print("输出: %s (%d B)" % (out, size))
    if conffiles:
        print("注意: apk 无 conffile 保护，以下配置在重装时会被覆盖，升级前请备份：")
        for c in conffiles:
            print("  " + c)
    if args.sign_key:
        keyname = os.path.basename(args.sign_key)
        if keyname.endswith(".rsa"):
            keyname = keyname[:-4]
        print("验签: %s verify --keys-dir <含 %s.rsa.pub 的目录> %s" % (apk, keyname, out))
    else:
        print("未签名包：安装需 --allow-untrusted")


if __name__ == "__main__":
    sys.exit(main())
