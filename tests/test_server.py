#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_server.py —— 第8题「基本功能要求」8 条 + 答辩验收四项 的自动验收脚本

用法（在仓库根目录）：
    python tests/test_server.py

它会自己启动 httpserver.exe、跑完所有检查、再关掉它。
不依赖 curl，也不依赖第三方库，只用标准库。

退出码 0 = 全部通过。
"""
import os
import sys
import socket
import subprocess
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
EXE = os.path.join(REPO, "httpserver.exe")
WWW = os.path.join(REPO, "www")
PORT = 8099

results = []


def check(tag, ok, detail=""):
    results.append((tag, ok, detail))
    print("  [%s] %-42s %s" % ("PASS" if ok else "FAIL", tag, detail))
    return ok


# ---------------------------------------------------------------- 原始请求
def raw_request(payload, port=PORT, timeout=3.0):
    """直接发原始字节，用来构造 curl 不敢发的畸形请求。
    返回 (状态码, 头字典, 正文 bytes, 原始响应 bytes)。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(payload)
        chunks = []
        while True:
            try:
                b = s.recv(65536)
            except (socket.timeout, ConnectionResetError):
                break
            if not b:
                break
            chunks.append(b)
        raw = b"".join(chunks)
    finally:
        try:
            s.close()
        except OSError:
            pass

    if not raw:
        return 0, {}, b"", b""
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    code = 0
    if lines and lines[0].startswith(b"HTTP/"):
        try:
            code = int(lines[0].split(b" ")[1])
        except (IndexError, ValueError):
            code = 0
    headers = {}
    for ln in lines[1:]:
        if b":" in ln:
            k, _, v = ln.partition(b":")
            headers[k.strip().lower().decode("latin-1")] = v.strip().decode("latin-1")
    return code, headers, body, raw


def get(path, method="GET"):
    req = ("%s %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
           "User-Agent: test_server.py\r\nAccept: */*\r\n"
           "Connection: close\r\n\r\n" % (method, path, PORT))
    return raw_request(req.encode("latin-1"))


# ---------------------------------------------------------------- 启动 / 停止
def start():
    proc = subprocess.Popen(
        [EXE, "-p", str(PORT), "-r", WWW, "-l", "access.log"],
        cwd=REPO,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    # 等端口可连（最多 5 秒）
    for _ in range(50):
        try:
            s = socket.create_connection(("127.0.0.1", PORT), timeout=0.2)
            s.close()
            return proc
        except OSError:
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("服务器 5 秒内没有起来，检查 %s 是否存在" % EXE)


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()


# ---------------------------------------------------------------- 各项检查
def t_basic():
    code, h, body, _ = get("/")
    check("(3) GET / 返回 200", code == 200, "code=%d" % code)
    check("(3) Content-Length 与实际字节数一致",
          h.get("content-length") == str(len(body)),
          "声明=%s 实际=%d" % (h.get("content-length"), len(body)))
    check("(3) Content-Type 是 text/html",
          h.get("content-type", "").startswith("text/html"),
          h.get("content-type", ""))


def t_mime():
    cases = [
        ("/style.css", "text/css", 1497),
        ("/app.js", "application/javascript", 652),
        ("/note.txt", "text/plain", 478),
        ("/img/photo.jpg", "image/jpeg", 3698),
        ("/img/banner.png", "image/png", 74030),
    ]
    for path, want_type, want_size in cases:
        code, h, body, _ = get(path)
        ct = h.get("content-type", "")
        ok = code == 200 and ct.startswith(want_type) and len(body) == want_size
        check("(3) %s MIME 与字节数" % path, ok,
              "%s | %d/%d 字节" % (ct.split(";")[0], len(body), want_size))


def t_head():
    _, h1, body1, _ = get("/index.html", "GET")
    code2, h2, body2, _ = get("/index.html", "HEAD")
    check("(2) HEAD 返回 200", code2 == 200, "code=%d" % code2)
    check("(2) HEAD 正文为空", len(body2) == 0, "body=%d 字节" % len(body2))
    check("(2) HEAD 的 Content-Length 与 GET 一致",
          h2.get("content-length") == h1.get("content-length"),
          "GET=%s HEAD=%s" % (h1.get("content-length"), h2.get("content-length")))


def t_dir():
    code, h, body, _ = get("/sub/")
    check("(4) 目录 /sub/ 返回 200", code == 200, "code=%d" % code)
    check("(4) 目录页含可点击链接", b"<a href" in body, "%d 字节" % len(body))
    code, h, body, _ = get("/img/")
    check("(4) 目录 /img/ 列出图片", code == 200 and b"photo.jpg" in body,
          "code=%d" % code)
    code, _, body, _ = get("/sub")
    check("(4) 无尾斜杠目录 /sub 返回目录页",
          code == 200 and b"page.html" in body, "code=%d" % code)

    _, _, home, _ = get("/")
    check("(3) 首页包含可用 /stats 与 /guestbook 入口",
          b"/stats" in home and b"/guestbook" in home, "已接入 /stats 与 /guestbook")


def t_errors():
    code, _, _, _ = get("/no_such_file_12345.html")
    check("(5) 不存在的文件返回 404", code == 404, "code=%d" % code)

    code, h, _, _ = get("/", "POST")
    check("(5) POST 返回 405", code == 405, "code=%d" % code)
    check("(5) 405 带 Allow 头", "allow" in h, h.get("allow", "缺失"))

    code, _, _, _ = raw_request(b"THIS-IS-NOT-HTTP\r\n\r\n")
    check("(5) 畸形请求返回 400", code == 400, "code=%d" % code)

    code, _, _, _ = raw_request(b"GET /\r\n\r\n")
    check("(5) 字段不全的请求行返回 400", code == 400, "code=%d" % code)

    code, _, _, _ = raw_request(
        b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 12abc\r\n\r\n")
    check("(5) 非法 Content-Length 返回 400", code == 400, "code=%d" % code)


def t_traversal():
    """9 条路径穿越样本，来自 OWASP / CWE-22 常见变体。"""
    samples = [
        ("/../outside_demo.txt", "明文 .."),
        ("/../../windows/win.ini", "双层 .."),
        ("/%2e%2e/outside_demo.txt", "编码的 .."),
        ("/%2e%2e%2foutside_demo.txt", "编码的 ../"),
        ("/..%5cwindows/win.ini", "编码的反斜杠"),
        ("/..\\windows/win.ini", "明文反斜杠"),
        ("/sub/../../etc/passwd", "子目录逃逸"),
        ("/....//outside_demo.txt", "双点混淆"),
        ("/a.txt%00.jpg", "NUL 截断"),
        ("/sub%2f..%2f..%2fetc/passwd", "编码斜杠绕过"),
        ("/note.txt.", "段尾点绕过"),
        ("/note.txt%20", "段尾空格绕过"),
        ("/CON", "Windows 保留设备名 CON"),
        ("/NUL.txt", "Windows 保留设备名 NUL.txt"),
    ]
    bad = []
    for path, desc in samples:
        code, _, _, _ = raw_request(
            ("GET %s HTTP/1.1\r\nHost: x\r\n\r\n" % path).encode("latin-1"))
        if code not in (400, 403, 404):
            bad.append("%s -> %d" % (path, code))
    check("(6) %d 条路径穿越样本全部被拦" % len(samples), not bad,
          "拦截成功" if not bad else "漏网: " + "; ".join(bad))


def t_concurrency():
    """100 个并发连接，每个独立线程，各自要一份首页。"""
    n = 100
    ok = [0]
    lock = threading.Lock()

    def one():
        try:
            code, h, body, _ = get("/")
            if code == 200 and len(body) > 0:
                with lock:
                    ok[0] += 1
        except OSError:
            pass

    threads = [threading.Thread(target=one) for _ in range(n)]
    t0 = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    cost = time.time() - t0
    check("(7) 100 并发请求全部成功", ok[0] == n,
          "%d/%d 成功，耗时 %.2fs" % (ok[0], n, cost))


def t_guestbook():
    from urllib.parse import urlencode
    code, h, body, _ = get("/guestbook")
    text = body.decode("utf-8", errors="replace")
    check("(扩展2) GET /guestbook 返回 200 且含留言表单",
          code == 200 and h.get("content-type", "").startswith("text/html")
          and 'method="POST"' in text and 'action="/guestbook"' in text,
          "code=%d %d 字节" % (code, len(body)))

    form = urlencode({"name": "701测试", "message": "Hello <script>alert(1)</script> 留言"}).encode("utf-8")
    req = (b"POST /guestbook HTTP/1.1\r\n"
           b"Host: 127.0.0.1:%d\r\n"
           b"Content-Type: application/x-www-form-urlencoded\r\n"
           b"Content-Length: %d\r\n"
           b"Connection: close\r\n\r\n" % (PORT, len(form))) + form
    code2, h2, _, _ = raw_request(req)
    check("(扩展2) POST /guestbook 提交成功返回 303 重定向",
          code2 == 303 and h2.get("location") == "/guestbook",
          "code=%d location=%s" % (code2, h2.get("location", "")))

    code3, _, body3, _ = get("/guestbook")
    text3 = body3.decode("utf-8", errors="replace")
    check("(扩展2) 留言已持久化且 <script> 已被转义",
          code3 == 200 and "701测试" in text3
          and "&lt;script&gt;alert(1)&lt;/script&gt;" in text3
          and "<script>alert(1)</script>" not in text3,
          "code=%d" % code3)

    empty_form = b"name=Tom&message=+++"
    req_bad = (b"POST /guestbook HTTP/1.1\r\n"
               b"Host: 127.0.0.1:%d\r\n"
               b"Content-Length: %d\r\n"
               b"Connection: close\r\n\r\n" % (PORT, len(empty_form))) + empty_form
    code4, _, _, _ = raw_request(req_bad)
    check("(扩展2) 空留言 POST 返回 400", code4 == 400, "code=%d" % code4)


def t_stats():
    code, h, body, _ = get("/stats")
    text = body.decode("utf-8", errors="replace")
    check("(扩展4) GET /stats 返回 200 且含总请求数与 Top10",
          code == 200 and h.get("content-type", "").startswith("text/html")
          and "总请求数" in text and "Top 10" in text and ">/<" in text,
          "code=%d %d 字节" % (code, len(body)))
    code2, h2, body2, _ = get("/stats", "HEAD")
    check("(扩展4) HEAD /stats 返回 200 且正文为空",
          code2 == 200 and len(body2) == 0 and int(h2.get("content-length", "0")) > 0,
          "code=%d body=%d" % (code2, len(body2)))


def t_config():
    conf = os.path.join(REPO, "_tmp_test.conf")
    tmplog = os.path.join(REPO, "_tmp_conf.log")
    with open(conf, "w", encoding="utf-8") as f:
        f.write("# temp test config\nport = 8102\nroot = www\nindex = about.html\nlog = _tmp_conf.log\n")

    proc = None
    proc2 = None
    try:
        proc = subprocess.Popen([EXE, "-c", conf], cwd=REPO,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for _ in range(50):
            try:
                s = socket.create_connection(("127.0.0.1", 8102), timeout=0.2)
                s.close()
                break
            except OSError:
                time.sleep(0.1)
        req = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8102\r\nConnection: close\r\n\r\n"
        code, _, body, _ = raw_request(req, port=8102)
        text = body.decode("utf-8", errors="replace")
        check("(扩展3) 配置文件指定端口与默认首页生效",
              code == 200 and "实现要点" in text,
              "port=8102 index=about.html code=%d" % code)
        stop(proc)
        proc = None

        proc2 = subprocess.Popen([EXE, "-c", conf, "-p", "8103"], cwd=REPO,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for _ in range(50):
            try:
                s = socket.create_connection(("127.0.0.1", 8103), timeout=0.2)
                s.close()
                break
            except OSError:
                time.sleep(0.1)
        req2 = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8103\r\nConnection: close\r\n\r\n"
        code2, _, _, _ = raw_request(req2, port=8103)
        check("(扩展3) 命令行参数 -p 覆盖配置文件端口",
              code2 == 200, "override port=8103 code=%d" % code2)
    finally:
        if proc:
            stop(proc)
        if proc2:
            stop(proc2)
        for fp in (conf, tmplog):
            if os.path.exists(fp):
                os.remove(fp)


def t_log():
    log = os.path.join(REPO, "access.log")
    if not os.path.exists(log):
        check("(8) 日志文件已生成", False, "access.log 不存在")
        return
    with open(log, "r", encoding="utf-8", errors="replace") as f:
        lines = [ln.rstrip("\n") for ln in f if not ln.startswith("#") and ln.strip()]
    check("(8) 日志文件已生成且有内容", len(lines) > 0, "%d 行" % len(lines))

    # 五字段：时间 | IP | 方法 路径 | 状态码 | 字节数
    sample = lines[-1] if lines else ""
    parts = [p.strip() for p in sample.split("|")]
    ok_fields = (len(parts) == 5
                 and len(parts[0]) == 19          # 2026-11-27 15:59:26
                 and (parts[1].replace(".", "").isdigit() or parts[1] == "-")
                 and parts[3].isdigit()
                 and parts[4].lstrip("-").isdigit())
    check("(8) 日志为五字段格式", ok_fields, sample)

    has_403 = any("| 403 |" in ln for ln in lines)
    has_404 = any("| 404 |" in ln for ln in lines)
    check("(8) 日志记录了 403 与 404", has_403 and has_404,
          "403=%s 404=%s" % (has_403, has_404))


def main():
    if not os.path.exists(EXE):
        print("找不到 %s" % EXE)
        print("请先运行 build.bat 或在根目录执行：")
        print("  gcc -O2 -Wall -Wextra -std=c11 src/*.c -o httpserver.exe -lws2_32")
        return 1

    log = os.path.join(REPO, "access.log")
    if os.path.exists(log):
        os.remove(log)          # 从干净状态开始，便于核对行数
    gb = os.path.join(REPO, "guestbook.txt")
    if os.path.exists(gb):
        os.remove(gb)           # 清理上次测试留言

    print("=== 第8题 基本要求 8 条 + 扩展 3 项 · 自动验收（端口 %d）===" % PORT)
    proc = start()
    try:
        t_basic()
        t_mime()
        t_head()
        t_dir()
        t_errors()
        t_traversal()
        t_concurrency()
        t_guestbook()
        t_stats()
    finally:
        time.sleep(0.3)
        stop(proc)
        if os.path.exists(gb):
            os.remove(gb)
    t_log()                     # 服务器停了再读日志，避免读到写一半的行
    t_config()                  # 单独启停验证配置文件与命令行覆盖

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print("\n结果：%d 通过，%d 失败" % (passed, total - passed))
    if passed == total:
        print("全部通过，可以答辩演示。")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
