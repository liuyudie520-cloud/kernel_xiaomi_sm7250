#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ReSukiSU / BakaSU 非 GKI 手动 hook 补丁器（面向 4.19 Qualcomm 内核，如 picasso）

用法:
    python3 .github/scripts/patch-resukisu-hooks.py <内核源码根目录>

背景:
ReSukiSU 在非 GKI 内核上只有 CONFIG_KSU_MANUAL_HOOK 一条路（tracepoint 方案只支持
GKI2 / 5.10+），因此必须在下面 4 个文件里插入 hook 调用:

    fs/stat.c         ksu_handle_stat / ksu_handle_newfstat_ret / ksu_handle_fstat64_ret
    fs/exec.c         ksu_handle_execveat / ksu_handle_post_execveat
    fs/open.c         ksu_handle_faccessat
    kernel/reboot.c   ksu_handle_sys_reboot

input / setuid / sys_read 三处由 CONFIG_KSU_MANUAL_HOOK_AUTO_* 在 LSM 层自动挂，
不需要改源码。

本脚本用"锚点插入"而不是打 unified diff，容忍不同厂商树的缩进、注释、换行差异；
找不到关键锚点会报错并以非 0 退出，方便 CI 直接失败而不是产出一个没 root 的内核。
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

MARKER = "ReSukiSU manual hook"

DONE: list[str] = []
WARN: list[str] = []
FAIL: list[str] = []


def rd(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="surrogateescape")


def wr(p: Path, s: str) -> None:
    p.write_text(s, encoding="utf-8", errors="surrogateescape")


def func_span(text: str, sig: str):
    """返回 (函数起始, 左花括号, 右花括号+1)。找不到返回 None。"""
    m = re.search(sig, text)
    if not m:
        return None
    b = text.find("{", m.end())
    if b < 0:
        return None
    depth = 0
    for i in range(b, len(text)):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return m.start(), b, i + 1
    return None


def decl(text: str, sig: str, lines: list[str]) -> str | None:
    """在函数定义前插入 extern 声明块（幂等）。"""
    s = func_span(text, sig)
    if not s:
        return None
    if lines[0] in text:
        return text
    pos = text.rfind("\n", 0, s[0]) + 1
    block = (
        f"/* {MARKER} */\n"
        "#ifdef CONFIG_KSU_MANUAL_HOOK\n"
        + "\n".join(lines)
        + "\n#endif\n\n"
    )
    return text[:pos] + block + text[pos:]


def inject(
    text: str,
    sig: str,
    anchors: list[str],
    payload: str,
    uniq: str,
    after: bool = False,
) -> str | None:
    """在函数内部、锚点行之前/之后插入语句（按锚点行缩进对齐）。"""
    s = func_span(text, sig)
    if not s:
        return None
    b, e = s[1], s[2]
    body = text[b:e]
    if uniq in body:
        return text
    pos = -1
    for a in anchors:
        m = re.search(a, body)
        if m:
            pos = b + m.start()
            break
    if pos < 0:
        return None
    line_start = text.rfind("\n", 0, pos) + 1
    indent = text[line_start:pos]
    if indent.strip():
        indent = "\t"
    at = line_start
    if after:
        nl = text.find("\n", pos)
        at = nl + 1 if nl >= 0 else pos
    out = ""
    for ln in payload.splitlines():
        if not ln.strip():
            out += "\n"
            continue
        s = ln.lstrip(" \t")
        out += (s if s.startswith("#") else indent + s) + "\n"
    return text[:at] + out + text[at:]


# --------------------------------------------------------------------------- stat
def patch_stat(root: Path) -> None:
    p = root / "fs" / "stat.c"
    if not p.exists():
        FAIL.append("fs/stat.c: 文件不存在")
        return
    text = rd(p)
    orig = text

    text = decl(
        text,
        r"SYSCALL_DEFINE4\(newfstatat,",
        ["extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);"],
    ) or text
    text = decl(
        text,
        r"SYSCALL_DEFINE4\(fstatat64,",
        ["extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);"],
    ) or text
    text = decl(
        text,
        r"SYSCALL_DEFINE2\(newfstat,",
        ["extern void ksu_handle_newfstat_ret(unsigned int *fd, struct stat __user **statbuf_ptr);"],
    ) or text
    text = decl(
        text,
        r"SYSCALL_DEFINE2\(fstat64,",
        ["extern void ksu_handle_fstat64_ret(unsigned long *fd, struct stat64 __user **statbuf_ptr);"],
    ) or text

    stat_call = (
        "#ifdef CONFIG_KSU_MANUAL_HOOK\n"
        "\tksu_handle_stat(&dfd, &filename, &flag);\n"
        "#endif"
    )
    anchors = [r"vfs_fstatat\(dfd, filename, &stat, flag\)", r"vfs_statx\("]

    hit_stat = False
    for sig in (r"SYSCALL_DEFINE4\(newfstatat,", r"SYSCALL_DEFINE4\(fstatat64,"):
        new = inject(text, sig, anchors, stat_call, "ksu_handle_stat(")
        if new is not None and new != text:
            text = new
            hit_stat = True
    if not hit_stat and not re.search(r"ksu_handle_stat\(", text):
        FAIL.append("fs/stat.c: 找不到 newfstatat/vfs_fstatat 锚点，stat hook 没挂上")

    # newfstat / fstat64 的返回值 hook（arm64 上通常没有这两个 syscall，找不到就跳过）
    for sig, snippet, uniq in (
        (r"SYSCALL_DEFINE2\(newfstat,", "ksu_handle_newfstat_ret(&fd, &statbuf);", "ksu_handle_newfstat_ret("),
        (r"SYSCALL_DEFINE2\(fstat64,", "ksu_handle_fstat64_ret(&fd, &statbuf);", "ksu_handle_fstat64_ret("),
    ):
        s = func_span(text, sig)
        if not s:
            continue
        b, e = s[1], s[2]
        body = text[b:e]
        if uniq in body:
            continue
        m = re.search(r"cp_new_stat(?:64)?\(&stat, statbuf\);", body)
        if not m:
            continue
        rel = body.find("return error;", m.end())
        if rel < 0:
            continue
        pos = b + rel
        ls = text.rfind("\n", 0, pos) + 1
        indent = text[ls:pos] or "\t"
        block = f"#ifdef CONFIG_KSU_MANUAL_HOOK\n{indent}{snippet}\n#endif\n"
        text = text[:ls] + block + text[ls:]

    if text != orig:
        wr(p, text)
        DONE.append("fs/stat.c")
    else:
        WARN.append("fs/stat.c: 没有改动（可能已打过）")


# --------------------------------------------------------------------------- exec
def patch_exec(root: Path) -> None:
    p = root / "fs" / "exec.c"
    if not p.exists():
        FAIL.append("fs/exec.c: 文件不存在")
        return
    text = rd(p)
    if "ksu_handle_execveat(" in text:
        WARN.append("fs/exec.c: 已有 hook，跳过")
        return

    text = decl(
        text,
        r"static int do_execveat_common\(",
        [
            "extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,",
            "\t\t\t\tvoid *argv, void *envp, int *flags);",
            "extern int ksu_handle_post_execveat(int *fd, struct filename **filename_ptr,",
            "\t\t\t\tvoid *argv, void *envp, int *flags, int *retval);",
        ],
    ) or text

    old = "return __do_execve_file(fd, filename, argv, envp, flags, NULL);"
    if old not in text:
        FAIL.append("fs/exec.c: 找不到 do_execveat_common 里的 __do_execve_file 返回语句")
        return
    new = (
        "#ifdef CONFIG_KSU_MANUAL_HOOK\n"
        "\tint retval;\n"
        "\n"
        "\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n"
        "\n"
        "\tretval = __do_execve_file(fd, filename, argv, envp, flags, NULL);\n"
        "\n"
        "\tksu_handle_post_execveat(&fd, &filename, &argv, &envp, &flags, &retval);\n"
        "\n"
        "\treturn retval;\n"
        "#else\n"
        "\treturn __do_execve_file(fd, filename, argv, envp, flags, NULL);\n"
        "#endif"
    )
    idx = text.find(old)
    ls = text.rfind("\n", 0, idx) + 1
    le = text.find("\n", idx)
    le = le if le >= 0 else len(text)
    text = text[:ls] + new + text[le:]
    wr(p, text)
    DONE.append("fs/exec.c")


# --------------------------------------------------------------------------- open
def patch_open(root: Path) -> None:
    p = root / "fs" / "open.c"
    if not p.exists():
        FAIL.append("fs/open.c: 文件不存在")
        return
    text = rd(p)
    orig = text
    text = decl(
        text,
        r"SYSCALL_DEFINE3\(faccessat,",
        [
            "extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,",
            "\t\t\t\tint *mode, int *flags);",
        ],
    ) or text

    payload = (
        "#ifdef CONFIG_KSU_MANUAL_HOOK\n"
        "\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);\n"
        "#endif"
    )
    new = inject(
        text,
        r"SYSCALL_DEFINE3\(faccessat,",
        [r"return do_faccessat\(", r"ksu_handle_faccessat\("],
        payload,
        "ksu_handle_faccessat(",
    )
    if new is None:
        FAIL.append("fs/open.c: 找不到 faccessat syscall 锚点")
        return
    text = new
    if text != orig:
        wr(p, text)
        DONE.append("fs/open.c")
    else:
        WARN.append("fs/open.c: 没有改动（可能已打过）")


# --------------------------------------------------------------------------- reboot
def patch_reboot(root: Path) -> None:
    payload = (
        "#ifdef CONFIG_KSU_MANUAL_HOOK\n"
        "\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n"
        "#endif"
    )
    exter = [
        "extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg);"
    ]
    for rel in ("kernel/reboot.c", "kernel/sys.c"):
        p = root / rel
        if not p.exists():
            continue
        text = rd(p)
        if "ksu_handle_sys_reboot(" in text:
            WARN.append(f"{rel}: 已有 hook，跳过")
            return
        if func_span(text, r"SYSCALL_DEFINE4\(reboot,") is None:
            continue
        text = decl(text, r"SYSCALL_DEFINE4\(reboot,", exter) or text
        new = inject(
            text,
            r"SYSCALL_DEFINE4\(reboot,",
            [r"int ret = 0;"],
            payload,
            "ksu_handle_sys_reboot(",
            after=True,
        )
        if new is None:
            FAIL.append(f"{rel}: 找不到 reboot syscall 里的 'int ret = 0;' 锚点")
            return
        wr(p, new)
        DONE.append(rel)
        return
    FAIL.append("kernel/reboot.c & kernel/sys.c: 都没找到 reboot syscall")


def verify(root: Path) -> None:
    need = {
        "fs/stat.c": "ksu_handle_stat(",
        "fs/exec.c": "ksu_handle_execveat(",
        "fs/open.c": "ksu_handle_faccessat(",
    }
    for rel, needle in need.items():
        p = root / rel
        if not p.exists() or needle not in rd(p):
            FAIL.append(f"校验失败: {rel} 里没有 {needle}")


def main() -> int:
    if len(sys.argv) < 2:
        print("用法: patch-resukisu-hooks.py <内核源码根目录>", file=sys.stderr)
        return 2
    root = Path(sys.argv[1]).resolve()
    if not (root / "Makefile").exists():
        print(f"[!] {root} 看起来不是内核源码根目录（没有 Makefile）", file=sys.stderr)
        return 2

    print(f"[+] 内核源码: {root}")
    patch_stat(root)
    patch_exec(root)
    patch_open(root)
    patch_reboot(root)
    verify(root)

    for x in DONE:
        print(f"  [ok]   {x}")
    for x in WARN:
        print(f"  [warn] {x}")
    for x in FAIL:
        print(f"  [fail] {x}", file=sys.stderr)

    if FAIL:
        print("\n[!] 有 hook 没打上，继续编译只会得到一个没有 root 的内核。", file=sys.stderr)
        print("[!] 打开对应文件，按 https://resukisu.org/zh-Hans/guide/manual-integrate.html 手动补，", file=sys.stderr)
        print("[!] 然后把报错的那段代码（函数签名 + 前后几行）发出来，改锚点即可。", file=sys.stderr)
        return 1

    print("\n[+] 四个文件的钩子全部就位。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
