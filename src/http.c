/*
 * http.c —— HTTP/1.1 协议层实现（王诗涵负责）
 * ===========================================================================
 * 负责：URL 编解码、HTML 转义、请求行与请求头解析、MIME 查表、响应发送。
 */
#include "http.h"

/* ---------------------------------------------------------------------------
 * 一、URL 解码 / 编码 与 HTML 转义
 * --------------------------------------------------------------------------- */
int hex_val(char c)
{//把字符转成数值 %2E 这种转义码是十六进制，先得有个"翻译单个字符"的小工具
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int url_decode(const char *src, char *dst, size_t dstsz)
{//把 %20→空格、%E4%...→字节还原；浏览器会把空格、中文编码后再发来，不解码就找不到文件
    size_t i = 0, o = 0;

    while (src[i] != '\0') {
        if (src[i] == '%') {
            int hi, lo, val;
            if (src[i + 1] == '\0' || src[i + 2] == '\0') return -1;
            hi = hex_val(src[i + 1]);
            lo = hex_val(src[i + 2]);
            if (hi < 0 || lo < 0) return -1;

            val = hi * 16 + lo;
            /* 拦截所有 C0 控制字符与 DEL：既防 %00 空字节截断，
            也防 %0d%0a（CRLF）注入响应头与访问日志 */
            if (val < 0x20 || val == 0x7f) return -1;
            if (o + 1 >= dstsz) return -1;
            dst[o++] = (char)val;
            i += 3;
        } else {
            if (o + 1 >= dstsz) return -1;
            dst[o++] = src[i++];
        }
    }
    dst[o] = '\0';
    return 0;
}

void url_encode(const char *in, char *out, size_t outsz)
{//把特殊字符变成 %XX（**URL 编码 **）
    const char hex[] = "0123456789ABCDEF";
    size_t o = 0;

    for (; *in != '\0' && o + 4 < outsz; ++in) {
        unsigned char c = (unsigned char)*in;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~' || c == '/') {
            out[o++] = (char)c;
        } else {
            out[o++] = '%';
            out[o++] = hex[c / 16];
            out[o++] = hex[c % 16];
        }
    }
    out[o] = '\0';
}
/* 解析 application/x-www-form-urlencoded 表单（如 name=Tom&message=Hi+all） */
//留言板 POST 提交的数据就是这种格式，这是扩展项的支撑
int form_get_field(const char *body, const char *key, char *out, size_t outsz)
{
    size_t      klen;
    const char *p;

    if (!body || !key || !out || outsz == 0) return -1;
    out[0] = '\0';
    klen = strlen(key);
    p = body;

    while (*p != '\0') {
        const char *amp = strchr(p, '&');
        size_t      seg = amp ? (size_t)(amp - p) : strlen(p);

        if (seg > klen && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *val  = p + klen + 1;
            size_t      vlen = seg - klen - 1;
            char        tmp[HTTP_MAX_BODY + 1];
            size_t      i;

            if (vlen >= sizeof(tmp)) vlen = sizeof(tmp) - 1;
            for (i = 0; i < vlen; ++i)
                tmp[i] = (val[i] == '+') ? ' ' : val[i];
            tmp[vlen] = '\0';
            return url_decode(tmp, out, outsz);
        }
        if (!amp) break;
        p = amp + 1;
    }
    return -1;
}

void html_escape(const char *in, char *out, size_t outsz)
{//把 <``>``&``" 变成 &lt; 等实体；防 XSS 注入
    size_t o = 0;
    for (; *in != '\0' && o + 8 < outsz; ++in) {
        switch (*in) {
        case '&':  memcpy(out + o, "&amp;",  5); o += 5; break;
        case '<':  memcpy(out + o, "&lt;",   4); o += 4; break;
        case '>':  memcpy(out + o, "&gt;",   4); o += 4; break;
        case '"':  memcpy(out + o, "&quot;", 6); o += 6; break;
        case '\'': memcpy(out + o, "&#39;",  5); o += 5; break;
        default:   out[o++] = *in; break;
        }
    }
    out[o] = '\0';
}

/* ---------------------------------------------------------------------------
 * 二、HTTP 请求解析（请求行 + 请求头 + 拆 ?query + URL 解码）
 * --------------------------------------------------------------------------- */
int parse_request_line(char *line, HttpRequest *r)
{//拆请求行 GET /a.png HTTP/1.1。校验方法必须是否均为字母、路径是否以 / 开头且不含控制字符、版本是否是 1.1/1.0。为什么要校验：畸形请求直接打回 400，不让脏数据进入后面的逻辑。
    char  *sp1, *sp2, *method, *target, *ver;
    size_t i, n;

    sp1 = strchr(line, ' ');
    if (!sp1) return -1;
    *sp1 = '\0';

    sp2 = strchr(sp1 + 1, ' ');
    if (!sp2) return -1;
    *sp2 = '\0';

    method = line;
    target = sp1 + 1;
    ver    = sp2 + 1;

    n = strlen(method);
    if (n == 0 || n >= sizeof(r->method)) return -1;
    for (i = 0; i < n; ++i)
        if (!isalpha((unsigned char)method[i])) return -1;
    memcpy(r->method, method, n + 1);

    n = strlen(target);
    if (n == 0 || n >= sizeof(r->target) || target[0] != '/') return -1;
    for (i = 0; i < n; ++i)
        if (iscntrl((unsigned char)target[i]) || target[i] == ' ') return -1;
    memcpy(r->target, target, n + 1);

    if (strcmp(ver, "HTTP/1.1") != 0 && strcmp(ver, "HTTP/1.0") != 0) return -1;
    snprintf(r->version, sizeof(r->version), "%s", ver);
    return 0;
}

int parse_header_line(char *line, HttpRequest *r)//拆每一行请求头。
{
    char  *colon = strchr(line, ':');
    char  *name, *val;
    size_t i;

    if (!colon || colon == line) return -1;
    *colon = '\0';
    name = line;
    val  = colon + 1;

    for (i = 0; name[i] != '\0'; ++i)
        if (name[i] == ' ' || name[i] == '\t' || iscntrl((unsigned char)name[i]))
            return -1;

    while (*val == ' ' || *val == '\t') ++val;

    if (++r->header_count > 64) return -1;

    if (str_caseeq(name, "Host")) {
        snprintf(r->host, sizeof(r->host), "%s", val);
    } else if (str_caseeq(name, "Connection")) {
        snprintf(r->connection, sizeof(r->connection), "%s", val);
    } else if (str_caseeq(name, "Content-Length")) {//严格转换，要求整行必须是纯数字（*endp != '\0' 就报错）
        char *endp = NULL;
        long  v;
        errno = 0;
        v = strtol(val, &endp, 10);//POST 的正文长度全靠它，解析错了会导致多读/少读，这是畸形请求检测的关键点。
        if (errno == ERANGE || v < 0 || endp == val) return -1;
        while (*endp == ' ' || *endp == '\t') ++endp;
        if (*endp != '\0') return -1;
        r->content_length = v;
    }
    return 0;
}

int split_target_query(HttpRequest *r)
{//把请求行拆成路径＋数据 purl_decode() 解码路径 ？后面是参数不是文件名，必须分离；解码后才能和真实文件对上。
    char *q = strchr(r->target, '?');
    char  rawpath[HTTP_MAX_TARGET];

    if (q) {
        size_t plen = (size_t)(q - r->target);
        if (plen >= sizeof(rawpath)) return -1;
        memcpy(rawpath, r->target, plen);
        rawpath[plen] = '\0';
        snprintf(r->query, sizeof(r->query), "%s", q + 1);
    } else {
        snprintf(rawpath, sizeof(rawpath), "%s", r->target);
        r->query[0] = '\0';
    }

    if (url_decode(rawpath, r->path, sizeof(r->path)) != 0) return -1;
    return (r->path[0] == '/') ? 0 : -1;
}

int http_parse(const char *raw, size_t len, HttpRequest *r)
{//申请一块内存，按 \r\n 逐行切，第一行交给 parse_request_line
 //，中间行交给 parse_header_line，遇到空行 \r\n\r\n 说明头结束，最后调 split_target_query。
    char *buf, *cur;
    int   first = 1, found_end = 0;

    memset(r, 0, sizeof(*r));
    if (len == 0 || len > HTTP_MAX_RAW) return -1;

    buf = (char *)malloc(len + 1);
    if (!buf) return -1;
    memcpy(buf, raw, len);// memcpy 一份：解析要用 \0 截断字符串，不能破坏原始缓冲区（日志还要用原文）。
    buf[len] = '\0';

    cur = buf;
    for (;;) {
        char *nl = strstr(cur, "\r\n");
        if (!nl) break;
        *nl = '\0';//主循环里 *nl = '\0',把 \r\n 改成结束符,才能一行一行处理。

        if (first) {
            if (parse_request_line(cur, r) != 0) { free(buf); return -1; }//主循环里 *nl = '\0',把 \r\n 改成结束符,才能一行一行处理。
            first = 0;
        } else if (*cur == '\0') {
            found_end = 1;
            break;
        } else {
            if (parse_header_line(cur, r) != 0) { free(buf); return -1; }
        }
        cur = nl + 2;
    }
    free(buf);

    if (first || !found_end) return -1;
    return split_target_query(r);
}

/* ---------------------------------------------------------------------------
 * 三、MIME 查表（14 种常用扩展名，覆盖作业要求的 html/css/js/jpg/png/txt）
 * --------------------------------------------------------------------------- */
//**MIME告诉浏览器 “我发给你的这个文件是什么类型，你该怎么渲染它”**。
/*定义一个结构体：

- `ext`：文件后缀名，比如 `".html"`
- `mime`：对应的 `Content-Type` 字符串*/
typedef struct { const char *ext; const char *mime; } MimeEnt;

const MimeEnt g_mime[] = {//数组 `g_mime` 就是一张对照表：拿到文件后缀，遍历这个数组，查出对应的 MIME 字符串，放进 HTTP 响应头。
    { ".html", "text/html; charset=utf-8"              },
    { ".htm",  "text/html; charset=utf-8"              },
    { ".css",  "text/css; charset=utf-8"               },
    { ".js",   "application/javascript; charset=utf-8" },
    { ".txt",  "text/plain; charset=utf-8"             },
    { ".log",  "text/plain; charset=utf-8"             },
    { ".jpg",  "image/jpeg"                            },
    { ".jpeg", "image/jpeg"                            },
    { ".png",  "image/png"                             },
    { ".gif",  "image/gif"                             },
    { ".ico",  "image/x-icon"                          },
    { ".svg",  "image/svg+xml"                         },
    { ".json", "application/json; charset=utf-8"       },
    { ".pdf",  "application/pdf"                       }
};

const char *mime_of(const char *path)//取路径最后一个 . 后面的后缀，在 14 项表里大小写无关地查，查不到就返回 application/octet-stream 兜底。
{
    const char *s1   = strrchr(path, '/');
    const char *s2   = strrchr(path, '\\');
    const char *base = path;
    const char *dot;
    size_t i;

    if (s1 && s1 + 1 > base) base = s1 + 1;
    if (s2 && s2 + 1 > base) base = s2 + 1;

    dot = strrchr(base, '.');
    if (!dot) return "application/octet-stream";

    for (i = 0; i < sizeof(g_mime) / sizeof(g_mime[0]); ++i)
        if (str_caseeq(dot, g_mime[i].ext)) return g_mime[i].mime;
    return "application/octet-stream";
}

/* ---------------------------------------------------------------------------
 * 四、HTTP 响应发送
 * --------------------------------------------------------------------------- */
int http_send_head(SOCKET s, int code, const char *reason,
                   const char *ctype, long length, const char *extra)
{
    char date[64], hdr[2048];
    int  n;

    time_http(date, sizeof(date));
    n = snprintf(hdr, sizeof(hdr),//用 snprintf 拼出状态行+所有响应头。拼成一个字符串,然后一次性发出去。
        "HTTP/1.1 %d %s\r\n"
        "Server: MiniHttpd/2.0\r\n"
        "Date: %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %ld\r\n"//nosniff 防 MIME 嗅探、X-Frame-Options 防点击劫持
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n"
        "%s"
        "\r\n",
        code, reason, date,
        ctype ? ctype : "text/html; charset=utf-8",
        length,
        extra ? extra : "");

    if (n < 0 || (size_t)n >= sizeof(hdr)) return -1;//*sp1 = '\0',把第一个空格改成结束符,才能把 GET 从整行里"切"出来;
    return net_send_all(s, hdr, (size_t)n);
}

int http_send_body(SOCKET s, const char *body, size_t len, int head_only)
{//正文在内存字符串里 目录页/统计表/留言板动态生成的内容
    if (head_only) return 0;
    return net_send_all(s, body, len);
}

int http_send_file(SOCKET s, FILE *fp, long length, int head_only)
{//正文在磁盘文件里，发磁盘文件,8KB 缓冲循环读发图片/html/css
    char buf[8192];/* 8KB 缓冲 */
    long left = length;

    if (head_only) return 0;
    while (left > 0) {//保证把 Content-Length 声明的字节数全部发完——头里说了发 45231 字节,正文就必须一个不少,少发浏览器会一直等、最后显示图片残缺。
        size_t want = (size_t)(left > (long)sizeof(buf) ? (long)sizeof(buf) : left);
        size_t got  = fread(buf, 1, want, fp);
        if (got == 0) return -1;
        if (net_send_all(s, buf, got) != 0) return -1;
        left -= (long)got;
    }
    return 0;
}

int http_send_error(SOCKET s, int code, const char *reason,
                    const char *detail, int head_only, const char *extra)
{
    char esc[1024], body[2048];
    int  n;

    html_escape(detail ? detail : "", esc, sizeof(esc));//把请求路径用 html_escape() 转义后嵌进去
    n = snprintf(body, sizeof(body),
        "<!DOCTYPE html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
        "<title>%d %s</title><style>"
        "body{font-family:Consolas,'Microsoft YaHei',monospace;background:#f7f8fa;"
        "color:#24292f;margin:0;padding:60px;text-align:center}"
        "h1{font-size:64px;margin:0;color:#d1242f}"
        "p{font-size:16px;color:#57606a}"
        "hr{border:0;border-top:1px solid #d0d7de;margin:28px auto;width:420px}"
        "small{color:#8c959f}</style></head><body>"
        "<h1>%d</h1><h2>%s</h2><p>%s</p><hr>"
        "<small>MiniHttpd/2.0 · C 语言课程大作业 第8题</small>"
        "</body></html>\n", code, reason, code, reason, esc);

    if (n < 0 || (size_t)n >= sizeof(body)) return -1;
    if (http_send_head(s, code, reason, "text/html; charset=utf-8",
                       (long)n, extra) != 0) return -1;
    if (http_send_body(s, body, (size_t)n, head_only) != 0) return -1;
    return n;//调 http_send_head() 发头、http_send_body() 发正文
}//400/403/404/405/500 到处都要用,封装后一行代码就能回一个完整错误页。
