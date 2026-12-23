# MiniHttpd 2.0 —— 简易 HTTP/1.1 静态文件服务器（C 语言）

C 语言程序设计大作业 · 第 8 题：**简易 HTTP 静态文件服务器**（Windows / MinGW-W64 版，**3 人 3 模块固定线程池重构版**）。

仅依赖 C 标准库与 Windows 原生 API（Winsock2 + 线程/信号量），无任何第三方库。完整实现**题库 8 项基本功能要求 + 3 项扩展项（POST 表单留言板 `/guestbook` + 配置文件 `server.conf` + 访问统计页 `/stats`）**，采用 **3 个核心模块（3 个 `.c` + 3 个 `.h`，共 1871 行）**，严格 1 对 1 对应 3 人分工，兼顾代码精简易读与高并发工程稳定性。

---

## 一、8 项基本要求完成情况

| # | 题库要求 | 负责模块与核心函数 | 说明 |
|---|---|---|---|
| 1 | TCP 监听，命令行指定端口与网站根目录 | `main.c` `create_listen_socket()` / `main()` | 支持 `-c` / `-p` / `-r` / `-l` / `-h`，设置 `SO_REUSEADDR` |
| 2 | 解析请求行与请求头，支持 GET 与 HEAD | `http.c` `http_parse()` | 拆分请求行/头/查询串，严格校验空行结束与 `Content-Length` |
| 3 | 静态文件响应，正确设置 `Content-Type`（≥6 种）与 `Content-Length` | `http.c` `mime_of()` / `http_send_file()` | 14 种 MIME 查表，8 KB 分块发送，二进制 `"rb"` 读取 |
| 4 | 目录浏览页 | `files.c` `files_render_dir()` | 目录优先选择排序、文件大小、修改时间、上级 `../` 链接、防 XSS 转义 |
| 5 | 404 / 403 / 400 错误页 | `http.c` `http_send_error()` | 带完整状态码与 HTML 错误说明，另含 405 / 500 / 503 |
| 6 | 路径穿越安全防御 | `files.c` `check_path_segments()` / `join_under_root()` / `is_inside_root()` | 三层防御 + Windows 保留设备名（`CON`/`NUL`/`COM1` 等）拦截 |
| 7 | 并发处理（≥10 并发，答辩测 100 并发） | `main.c` `pool_init()` / `pool_push()` / `pool_pop()` | **16 线程固定线程池 + 256 槽环形队列 + 信号量调度**，支持 Ctrl+C 优雅退出 |
| 8 | 访问日志（时间/IP/路径/状态码/字节数） | `files.c` `log_access()` | 追加写入 `access.log`，`CRITICAL_SECTION` 互斥锁 + `fflush` 立即刷盘 |
| 扩展 2 | POST 表单处理（在线留言板 `/guestbook`） | `http.c` `form_get_field()` / `files.c` `guestbook_*()` / `main.c` `recv_http_body()` | 按 `Content-Length` 补读请求体、解析表单、互斥锁持久化落盘、`html_escape` 防注入、303 重定向防刷新重复提交 |
| 扩展 3 | 配置文件（端口、根目录、默认首页、日志） | `main.c` `load_config_file()` / `server.conf` | 自动加载 `server.conf`（支持 `-c` 指定），优先级：`默认值 < 配置文件 < 命令行参数` |
| 扩展 4 | 访问统计页 `/stats`（总请求数 + 热门 Top10） | `files.c` `stats_record()` / `stats_render_html()` | 临界区安全计数 + 锁外快照选择排序，实时渲染 Top10 统计网页（支持 GET/HEAD） |

---

## 二、目录结构与三人分工

```text
.
├── src/                         核心源码（3 个 .c + 3 个 .h，共 1871 行）
│   ├── net.h   + main.c         成员 A：TCP 监听、配置文件加载、16 线程固定线程池、POST 请求体接收与主控分发
│   ├── http.h  + http.c         成员 B：HTTP 请求解析、表单解析、URL 编解码、HTML 转义、MIME、响应构造
│   └── files.h + files.c        成员 C：三层路径安全、目录浏览 HTML、访问日志、/stats 统计 Top10、/guestbook 留言板
├── server.conf                  扩展项 3 默认配置文件（port / root / index / log）
├── www/                         演示站点（html / css / js / jpg / png / txt + 子目录）
├── tests/
│   ├── test_server.py           35 项全自动验收脚本（含 14 条安全样本 + 100 并发 + 扩展 2/3/4）
│   └── stress_demo.py           答辩现场一键并发压测 + 穿越攻击 + 日志抽查脚本
├── docs/
│   ├── DEFENSE_GUIDE.md         答辩通关指南（1 分钟全局图、3 人台词、高频 12 问）
│   ├── ARCHITECTURE.md          架构原理、固定线程池图解与路径安全报告素材
│   ├── TUTORIAL_0_OVERVIEW.md   逐行精读教程 0：总览、5 个 C 前置小课堂与 14 步接力图
│   ├── TUTORIAL_B_HTTP.md       逐行精读教程 B：成员 B（http.h + http.c + 5 道抽查题）
│   ├── TUTORIAL_C_FILES_LOG.md  逐行精读教程 C：成员 C（files.h + files.c + 5 道抽查题）
│   └── TUTORIAL_A_NET_POOL.md   逐行精读教程 A：成员 A（net.h + main.c + 5 道抽查题）
├── labs/threads/                配套线程基础实验（串行/并发、竞态、加锁、死锁）
├── build.bat                    Windows 一键编译
└── run.bat                      Windows 一键启动
```

---

## 三、快速开始（Windows + MinGW-W64）

### 1. 编译
双击 `build.bat`，或在终端执行：
```bat
gcc -O2 -Wall -Wextra -std=c11 src\main.c src\http.c src\files.c -o httpserver.exe -lws2_32
```
> `-lws2_32` 必须放在命令最末尾（GNU 链接器单遍扫描）。

### 2. 运行
双击 `run.bat`（自动读取同目录 `server.conf`），或通过命令行参数覆盖配置：
```bat
httpserver.exe -c server.conf -p 8080 -r www -l access.log
```
浏览器访问首页 <http://127.0.0.1:8080/>、在线留言板 <http://127.0.0.1:8080/guestbook> 或实时统计页 <http://127.0.0.1:8080/stats>。

### 3. 自动验收与现场压测演示
```bat
:: 35 项全自动验收（自动启停服务器，覆盖 8 项基本要求 + 扩展 2/3/4）
python tests\test_server.py

:: 服务器已启动时，一键演示 100 并发 + 12 条安全攻击拦截 + 最近日志
python tests\stress_demo.py
``
