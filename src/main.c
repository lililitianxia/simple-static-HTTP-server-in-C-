/*
 * main.c —— 网络监听、16 线程固定线程池与主控分发（成员 A 负责）
 * ===========================================================================
 * 架构亮点：
 *   主线程只做 accept() 把新连接放进环形队列（叫号机），
 *   16 个常驻工作线程用信号量领号、并行处理 HTTP 请求，
 *   避免了高并发时反复创建/销毁线程的开销，并支持 Ctrl+C 优雅退出。
 */
#include "net.h"
#include "http.h"
#include "files.h"

#define CONN_TIMEOUT_SEC  10
#define POOL_THREADS      16      /* 常驻工作线程数 */
#define QUEUE_CAP         256     /* 连接等待队列容量 */

FileServerConfig g_cfg;
volatile int     g_running     = 1;
SOCKET           g_listen_sock = INVALID_SOCKET;

/* ---------------------------------------------------------------------------
 * 一、基础网络收发与时间格式化（供 http.c / files.c 共同调用）
 * --------------------------------------------------------------------------- */
int net_recv(SOCKET s, void *buf, size_t n)
{
    int want = (n > 65536) ? 65536 : (int)n;
    return (int)recv(s, (char *)buf, want, 0);
}

int net_send_all(SOCKET s, const void *buf, size_t n)
{
    const char *p    = (const char *)buf;
    size_t      left = n;

    while (left > 0) {
        int chunk = (int)(left > 8192 ? 8192 : left);
        int sent  = (int)send(s, p, chunk, 0);
        if (sent <= 0) return -1;
        p    += sent;
        left -= (size_t)sent;
    }
    return 0;
}

void time_now(char *buf, size_t n)
{
    time_t    t = time(NULL);
    struct tm tmv;
    if (localtime_s(&tmv, &t) != 0) { snprintf(buf, n, "1970-01-01 00:00:00"); return; }
    strftime(buf, n, "%Y-%m-%d %H:%M:%S", &tmv);
}

void time_http(char *buf, size_t n)
{
    time_t    t = time(NULL);
    struct tm tmv;
    if (gmtime_s(&tmv, &t) != 0) { snprintf(buf, n, "Thu, 01 Jan 1970 00:00:00 GMT"); return; }
    strftime(buf, n, "%a, %d %b %Y %H:%M:%S GMT", &tmv);
}

/* ---------------------------------------------------------------------------
 * 二、TCP 监听与连接超时
 * --------------------------------------------------------------------------- */
SOCKET create_listen_socket(unsigned short port, int backlog)
{
    SOCKET             srv;
    struct sockaddr_in addr;
    int                on = 1;

    srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv == INVALID_SOCKET) {
        fprintf(stderr, "[net] socket() 失败（错误码 %d）\n", WSAGetLastError());
        return INVALID_SOCKET;
    }

    (void)setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char *)&on, sizeof(on));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port        = htons(port);

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "[net] bind(%u) 失败（错误码 %d）：端口可能已被占用\n",
                (unsigned)port, WSAGetLastError());
        closesocket(srv);
        return INVALID_SOCKET;
    }
    if (listen(srv, backlog) < 0) {
        fprintf(stderr, "[net] listen() 失败（错误码 %d）\n", WSAGetLastError());
        closesocket(srv);
        return INVALID_SOCKET;
    }
    return srv;
}

void set_socket_timeout(SOCKET s, int seconds)
{
    DWORD ms = (DWORD)seconds * 1000;
    (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof(ms));
    (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&ms, sizeof(ms));
}

/* ---------------------------------------------------------------------------
 * 三、单连接 HTTP 请求处理流程
 * --------------------------------------------------------------------------- */

size_t find_eoh(const char *buf, size_t used)
{
    size_t i;
    if (used < 4) return 0;
    for (i = 0; i + 3 < used; ++i)
        if (buf[i] == '\r' && buf[i + 1] == '\n' &&
            buf[i + 2] == '\r' && buf[i + 3] == '\n')
            return i + 4;
    return 0;
}

size_t recv_http_header(SOCKET s, char *buf, size_t cap, size_t *out_used)
{
    size_t used = 0;
    while (used < cap - 1) {
        int    n = net_recv(s, buf + used, cap - 1 - used);
        size_t eoh;
        if (n <= 0) break;
        used += (size_t)n;
        buf[used] = '\0';
        eoh = find_eoh(buf, used);
        if (eoh != 0) { *out_used = used; return eoh; }
    }
    *out_used = used;
    return 0;
}

int recv_http_body(SOCKET s, const char *initial, size_t initial_len,
                   long content_length, char *body_out, size_t cap)
{
    size_t want, got;

    if (content_length < 0 || content_length > HTTP_MAX_BODY ||
        (size_t)content_length >= cap) {
        return -1;
    }
    want = (size_t)content_length;
    got  = (initial_len < want) ? initial_len : want;
    if (got > 0) memcpy(body_out, initial, got);

    while (got < want) {
        int n = net_recv(s, body_out + got, want - got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    body_out[want] = '\0';
    return 0;
}

void handle_connection(const Conn *c)
{
    char   buf[HTTP_MAX_RAW + 1];
    char   body[HTTP_MAX_BODY + 1];
    size_t used = 0, eoh;

    set_socket_timeout(c->sock, CONN_TIMEOUT_SEC);
    eoh = recv_http_header(c->sock, buf, sizeof(buf), &used);

    if (eoh == 0) {
        if (used > 0) {
            int n = http_send_error(c->sock, 400, "Bad Request",
                                    "请求头不完整或超过服务器上限", 0, NULL);
            log_access(c->ip, "-", "-", 400, n > 0 ? (long)n : 0);
        }
    } else {
        HttpRequest req;
        long        bytes = 0;
        body[0] = '\0';
        if (http_parse(buf, eoh, &req) != 0) {
            int n = http_send_error(c->sock, 400, "Bad Request",
                                    "请求行或请求头格式非法", 0, NULL);
            log_access(c->ip, "-", "-", 400, n > 0 ? (long)n : 0);
        } else if (strcmp(req.method, "POST") == 0 && req.content_length > 0 &&
                   recv_http_body(c->sock, buf + eoh, used - eoh,
                                  req.content_length, body, sizeof(body)) != 0) {
            int n = http_send_error(c->sock, 400, "Bad Request",
                                    "POST 请求体不完整或超过 4096 字节上限", 0, NULL);
            log_access(c->ip, req.method, req.target, 400, n > 0 ? (long)n : 0);
        } else {
            int status = handle_request(c, &req, body, &bytes);
            log_access(c->ip, req.method, req.target, status, bytes);
        }
    }
    closesocket(c->sock);
}

int handle_request(const Conn *c, const HttpRequest *req, const char *body, long *bytes)
{
    char  full[2048], mime[128];
    int   head_only = strcmp(req->method, "HEAD") == 0;
    int   rc, n;
    long  len;
    FILE *fp;

    *bytes = 0;

    /* 扩展项 2：POST /guestbook 表单提交留言 */
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/guestbook") == 0) {
        char name[64], msg[512];
        name[0] = '\0';
        msg[0]  = '\0';
        stats_record(req->path);
        (void)form_get_field(body, "name", name, sizeof(name));
        if (form_get_field(body, "message", msg, sizeof(msg)) != 0 ||
            guestbook_add(name, msg) != 0) {
            n = http_send_error(c->sock, 400, "Bad Request",
                                "留言内容不能为空或表单编码非法", 0, NULL);
            if (n > 0) *bytes = (long)n;
            return 400;
        }
        http_send_head(c->sock, 303, "See Other", "text/html; charset=utf-8",
                       0, "Location: /guestbook\r\n");
        return 303;
    }

    if (strcmp(req->method, "GET") != 0 && !head_only) {
        n = http_send_error(c->sock, 405, "Method Not Allowed",
                            "该路径仅支持 GET 与 HEAD 方法（POST 仅用于 /guestbook）", head_only,
                            "Allow: GET, HEAD\r\n");
        if (n > 0) *bytes = (long)n;
        return 405;
    }

    stats_record(req->path);

    /* 扩展项 2：在线留言板页面 GET/HEAD /guestbook */
    if (strcmp(req->path, "/guestbook") == 0) {
        char *html = guestbook_render_html();
        if (!html) {
            n = http_send_error(c->sock, 500, "Internal Server Error",
                                "留言板页面生成失败", head_only, NULL);
            if (n > 0) *bytes = (long)n;
            return 500;
        }
        len = (long)strlen(html);
        if (http_send_head(c->sock, 200, "OK", "text/html; charset=utf-8",
                           len, NULL) == 0 &&
            http_send_body(c->sock, html, (size_t)len, head_only) == 0) {
            *bytes = head_only ? 0 : len;
        }
        free(html);
        return 200;
    }

    /* 扩展项 4：访问统计页 /stats */
    if (strcmp(req->path, "/stats") == 0) {
        char *html = stats_render_html();
        if (!html) {
            n = http_send_error(c->sock, 500, "Internal Server Error",
                                "统计页面生成失败", head_only, NULL);
            if (n > 0) *bytes = (long)n;
            return 500;
        }
        len = (long)strlen(html);
        if (http_send_head(c->sock, 200, "OK", "text/html; charset=utf-8",
                           len, NULL) == 0 &&
            http_send_body(c->sock, html, (size_t)len, head_only) == 0) {
            *bytes = head_only ? 0 : len;
        }
        free(html);
        return 200;
    }

    rc = files_resolve(&g_cfg, req->path, full, sizeof(full), mime, sizeof(mime));

    if (rc == 1) {
        char *html = files_render_dir(req->path, full);
        if (!html) {
            n = http_send_error(c->sock, 500, "Internal Server Error",
                                "目录列表生成失败", head_only, NULL);
            if (n > 0) *bytes = (long)n;
            return 500;
        }
        len = (long)strlen(html);
        if (http_send_head(c->sock, 200, "OK", "text/html; charset=utf-8",
                           len, NULL) == 0 &&
            http_send_body(c->sock, html, (size_t)len, head_only) == 0) {
            *bytes = head_only ? 0 : len;
        }
        free(html);
        return 200;
    }

    if (rc != 0) {
        int         code   = (rc == 403) ? 403 : 404;
        const char *reason = (rc == 403) ? "Forbidden" : "Not Found";
        const char *hint   = (rc == 403) ?
            "路径被拒绝或文件不可读（路径穿越或非法设备名已被安全模块拦截）" :
            "请求的文件在网站根目录下不存在";
        char detail[HTTP_MAX_TARGET + 256];

        snprintf(detail, sizeof(detail), "%s。请求路径：%s", hint, req->target);
        n = http_send_error(c->sock, code, reason, detail, head_only, NULL);
        if (n > 0) *bytes = (long)n;
        return code;
    }

    fp = fopen(full, "rb");
    if (!fp) {
        n = http_send_error(c->sock, 403, "Forbidden",
                            "文件存在但无读取权限", head_only, NULL);
        if (n > 0) *bytes = (long)n;
        return 403;
    }
    if (fseek(fp, 0, SEEK_END) != 0 || (len = ftell(fp)) < 0) {
        fclose(fp);
        n = http_send_error(c->sock, 500, "Internal Server Error",
                            "无法获取文件长度", head_only, NULL);
        if (n > 0) *bytes = (long)n;
        return 500;
    }
    rewind(fp);

    if (http_send_head(c->sock, 200, "OK", mime, len, NULL) == 0 &&
        http_send_file(c->sock, fp, len, head_only) == 0) {
        *bytes = head_only ? 0 : len;
    }
    fclose(fp);
    return 200;
}

/* ---------------------------------------------------------------------------
 * 四、固定线程池（16 常驻线程 + 环形队列 + 信号量 + 临界区）
 * --------------------------------------------------------------------------- */
Conn             g_queue[QUEUE_CAP];
int              g_q_head  = 0;
int              g_q_tail  = 0;
int              g_q_count = 0;
CRITICAL_SECTION g_q_lock;
HANDLE           g_q_sem   = NULL;
HANDLE           g_workers[POOL_THREADS];

int pool_push(Conn conn)
{
    EnterCriticalSection(&g_q_lock);
    if (g_q_count >= QUEUE_CAP) {
        LeaveCriticalSection(&g_q_lock);
        return -1;
    }
    g_queue[g_q_tail] = conn;
    g_q_tail = (g_q_tail + 1) % QUEUE_CAP;
    g_q_count++;
    LeaveCriticalSection(&g_q_lock);

    ReleaseSemaphore(g_q_sem, 1, NULL);   /* 叫号机发出一张新号 */
    return 0;
}

int pool_pop(Conn *out)
{
    for (;;) {
        WaitForSingleObject(g_q_sem, INFINITE);  /* 没任务时原地休眠，不占 CPU */
        EnterCriticalSection(&g_q_lock);
        if (g_q_count > 0) {
            *out = g_queue[g_q_head];
            g_q_head = (g_q_head + 1) % QUEUE_CAP;
            g_q_count--;
            LeaveCriticalSection(&g_q_lock);
            return 1;
        }
        LeaveCriticalSection(&g_q_lock);
        if (!g_running) return 0;                /* 收到停机信号且队列已空，退出 */
    }
}

unsigned __stdcall pool_worker(void *arg)
{
    Conn c;
    (void)arg;
    while (pool_pop(&c)) {
        handle_connection(&c);
    }
    return 0;
}

int pool_init(void)
{
    int i;
    InitializeCriticalSection(&g_q_lock);
    g_q_sem = CreateSemaphoreA(NULL, 0, QUEUE_CAP + POOL_THREADS, NULL);
    if (!g_q_sem) { DeleteCriticalSection(&g_q_lock); return -1; }

    for (i = 0; i < POOL_THREADS; ++i) {
        uintptr_t h = _beginthreadex(NULL, 0, pool_worker, NULL, 0, NULL);
        if (h == 0) {
            int k;
            g_running = 0;
            ReleaseSemaphore(g_q_sem, i, NULL);
            for (k = 0; k < i; ++k) {
                WaitForSingleObject(g_workers[k], 2000);
                CloseHandle(g_workers[k]);
            }
            CloseHandle(g_q_sem);
            DeleteCriticalSection(&g_q_lock);
            return -1;
        }
        g_workers[i] = (HANDLE)h;
    }
    return 0;
}

void pool_shutdown(void)
{
    int i;
    ReleaseSemaphore(g_q_sem, POOL_THREADS, NULL);
    WaitForMultipleObjects(POOL_THREADS, g_workers, TRUE, 3000);
    for (i = 0; i < POOL_THREADS; ++i) CloseHandle(g_workers[i]);
    CloseHandle(g_q_sem);
    DeleteCriticalSection(&g_q_lock);
}

/* ---------------------------------------------------------------------------
 * 五、Ctrl+C 退出与主入口
 * --------------------------------------------------------------------------- */
BOOL WINAPI console_handler(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) {
        g_running = 0;
        if (g_listen_sock != INVALID_SOCKET) {
            closesocket(g_listen_sock);
            g_listen_sock = INVALID_SOCKET;
        }
        return TRUE;
    }
    return FALSE;
}

void usage(const char *prog)
{
    printf("用法: %s [选项]\n"
           "  -c <文件>   配置文件（默认 server.conf，命令行参数会覆盖配置项）\n"
           "  -p <端口>   监听端口（默认 8080）\n"
           "  -r <目录>   网站根目录（默认 ./www）\n"
           "  -l <文件>   访问日志（默认 access.log，追加写）\n"
           "  -h          显示本帮助\n", prog);
}

/* 去掉字符串首尾空白与换行（配置文件解析辅助） */
char *trim_spaces(char *s)
{
    size_t len;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' ||
                       s[len - 1] == '\r' || s[len - 1] == '\n')) {
        s[--len] = '\0';
    }
    return s;
}

/* 扩展项 3：加载 key = value 格式配置文件；成功返回 0，打开失败返回 -1 */
int load_config_file(const char *path, int *port,
                            char *root, size_t rootsz,
                            char *index_file, size_t idxsz,
                            char *log_path, size_t logsz)
{
    FILE *fp = fopen(path, "r");
    char  line[1024];

    if (!fp) return -1;
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *hash = strchr(line, '#');
        char *eq, *key, *val;

        if (hash) *hash = '\0';
        eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';

        key = trim_spaces(line);
        val = trim_spaces(eq + 1);
        if (key[0] == '\0' || val[0] == '\0') continue;

        if (str_caseeq(key, "port"))       *port = atoi(val);
        else if (str_caseeq(key, "root"))  snprintf(root, rootsz, "%s", val);
        else if (str_caseeq(key, "index")) snprintf(index_file, idxsz, "%s", val);
        else if (str_caseeq(key, "log"))   snprintf(log_path, logsz, "%s", val);
    }
    fclose(fp);
    return 0;
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    int     port = 8080, i;
    char    conf_path[1024] = "server.conf";
    int     conf_explicit   = 0;
    int     conf_loaded     = 0;
    char    root_in[1024]   = "./www";
    char    log_path[1024]  = "access.log";
    SOCKET  srv;

    snprintf(g_cfg.index_file, sizeof(g_cfg.index_file), "index.html");

    /* 第一遍扫描：先找 -h 和 -c（确保配置文件先加载，命令行参数再覆盖它） */
    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            snprintf(conf_path, sizeof(conf_path), "%s", argv[++i]);
            conf_explicit = 1;
        }
    }

    if (load_config_file(conf_path, &port, root_in, sizeof(root_in),
                         g_cfg.index_file, sizeof(g_cfg.index_file),
                         log_path, sizeof(log_path)) == 0) {
        conf_loaded = 1;
    } else if (conf_explicit) {
        fprintf(stderr, "无法打开指定的配置文件: %s\n", conf_path);
        return 1;
    }

    /* 第二遍扫描：命令行参数覆盖配置文件 */
    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-c") == 0 && i + 1 < argc)
            ++i;
        else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc)
            port = atoi(argv[++i]);
        else if (strcmp(argv[i], "-r") == 0 && i + 1 < argc)
            snprintf(root_in, sizeof(root_in), "%s", argv[++i]);
        else if (strcmp(argv[i], "-l") == 0 && i + 1 < argc)
            snprintf(log_path, sizeof(log_path), "%s", argv[++i]);
        else {
            fprintf(stderr, "未知参数: %s\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }
    if (port < 1 || port > 65535) {
        fprintf(stderr, "端口必须在 1~65535 之间\n");
        return 1;
    }

    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCtrlHandler(console_handler, TRUE);

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "[net] WSAStartup 失败（错误码 %d）\n", WSAGetLastError());
        return 1;
    }
    if (files_init_root(root_in, &g_cfg) != 0) {
        fprintf(stderr, "网站根目录无效或不存在: %s\n", root_in);
        WSACleanup();
        return 1;
    }
    if (log_init(log_path) != 0) { WSACleanup(); return 1; }
    stats_init();
    guestbook_init("guestbook.txt");

    srv = create_listen_socket((unsigned short)port, 128);
    if (srv == INVALID_SOCKET) { guestbook_close(); stats_close(); log_close(); WSACleanup(); return 1; }
    g_listen_sock = srv;

    if (pool_init() != 0) {
        fprintf(stderr, "[pool] 线程池初始化失败\n");
        closesocket(srv);
        guestbook_close();
        stats_close();
        log_close();
        WSACleanup();
        return 1;
    }

    printf("==========================================================\n");
    printf("  MiniHttpd/2.0  简易 HTTP 静态文件服务器（3 模块线程池版）\n");
    printf("----------------------------------------------------------\n");
    printf("  配置文件   : %s\n", conf_loaded ? conf_path : "(未加载，使用默认值)");
    printf("  监听端口   : %d\n", port);
    printf("  网站根目录 : %s\n", g_cfg.root);
    printf("  默认首页   : %s\n", g_cfg.index_file);
    printf("  访问日志   : %s\n", log_path);
    printf("  统计页面   : http://127.0.0.1:%d/stats\n", port);
    printf("  在线留言板 : http://127.0.0.1:%d/guestbook\n", port);
    printf("  并发模型   : 固定线程池（%d 线程 / 队列容量 %d）\n", POOL_THREADS, QUEUE_CAP);
    printf("  浏览器访问 : http://127.0.0.1:%d/\n", port);
    printf("  按 Ctrl+C 停止\n");
    printf("==========================================================\n");
    fflush(stdout);

    while (g_running) {
        struct sockaddr_in peer;
        int                plen = (int)sizeof(peer);
        SOCKET             cli  = accept(srv, (struct sockaddr *)&peer, &plen);
        Conn               conn;

        if (cli == INVALID_SOCKET) {
            if (!g_running) break;
            continue;
        }

        conn.sock = cli;
        if (inet_ntop(AF_INET, &peer.sin_addr, conn.ip, sizeof(conn.ip)) == NULL)
            snprintf(conn.ip, sizeof(conn.ip), "0.0.0.0");

        if (pool_push(conn) != 0) {
            http_send_error(cli, 503, "Service Unavailable",
                            "服务器请求队列已满，请稍后重试", 0, NULL);
            log_access(conn.ip, "-", "-", 503, 0);
            closesocket(cli);
        }
    }

    printf("\n正在等待线程池处理完剩余请求...\n");
    if (g_listen_sock != INVALID_SOCKET) {
        closesocket(g_listen_sock);
        g_listen_sock = INVALID_SOCKET;
    }
    pool_shutdown();
    guestbook_close();
    stats_close();
    log_close();
    WSACleanup();
    return 0;
}
