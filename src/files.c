/*
 * files.c —— 文件服务、三层路径安全、目录浏览与访问日志（成员 C 负责）
 * ==========================================================================
 * 路径安全三层防御（答辩必查）：
 *   L1  check_path_segments()：URL 解码后逐段拦截 ".."、'\'、':'、通配符、
 *       控制字符、段尾 '.' / 空格，以及 Windows 保留设备名（CON/NUL/COM1 等）
 *   L2  join_under_root()    ：只从 cfg->root 起逐段拼接，绝不信任客户端路径
 *   L3  is_inside_root()     ：_fullpath 规范化后做大小写无关前缀与边界校验
 */
#include "files.h"
#include "http.h"

#define MAX_DIR_ENTRIES 1024

typedef struct {
    char name[260];
    int  is_dir;
    long size;
    char mtime[32];
} DirEnt;

/* ---------------------------------------------------------------------------
 * 一、路径规范化与根目录初始化
 * --------------------------------------------------------------------------- */
int canonicalize(const char *in, char *out, size_t outsz)
{
    size_t len;
    if (_fullpath(out, in, outsz) == NULL) return -1;

    len = strlen(out);
    while (len > 1 && out[len - 1] == PATH_SEP) {
        if (len == 3 && out[1] == ':') break;   /* 保留盘符根目录如 "C:\" */
        out[--len] = '\0';
    }
    return 0;
}

int files_init_root(const char *root_in, FileServerConfig *cfg)
{
    struct _stat st;
    if (canonicalize(root_in, cfg->root, sizeof(cfg->root)) != 0) return -1;
    if (_stat(cfg->root, &st) != 0 || !IS_DIR(st)) return -1;
    return 0;
}

/* ---------------------------------------------------------------------------
 * 二、三层路径安全防御（L1 / L2 / L3）
 * --------------------------------------------------------------------------- */
/* 拦截 Windows 保留设备名（如 CON、NUL、AUX、COM1、LPT1 及 NUL.txt），防止 fopen 挂死 */
int is_win_reserved_name(const char *seg, size_t len)
{
    const char *const k_res[] = {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };
    char   stem[16];
    size_t base_len = 0, i;

    while (base_len < len && seg[base_len] != '.') base_len++;
    if (base_len == 0 || base_len >= sizeof(stem)) return 0;

    memcpy(stem, seg, base_len);
    stem[base_len] = '\0';
    for (i = 0; i < sizeof(k_res) / sizeof(k_res[0]); ++i)
        if (str_caseeq(stem, k_res[i])) return 1;
    return 0;
}

/* L1：解码后按 '/' 分段校验；返回 0 安全，-1 拒绝 */
int check_path_segments(const char *p)
{
    size_t i = 0;

    if (p[0] != '/') return -1;
    if (strchr(p, '\\') != NULL) return -1;
    if (strchr(p, ':')  != NULL) return -1;
    if (strpbrk(p, "*?\"<>|") != NULL) return -1;

    while (p[i] != '\0') {
        size_t start, seg_len, k;

        while (p[i] == '/') i++;
        if (p[i] == '\0') break;

        start = i;
        while (p[i] != '\0' && p[i] != '/') i++;
        seg_len = i - start;

        if (seg_len == 0 || seg_len > 255) return -1;
        if (seg_len == 1 && p[start] == '.') continue;
        if (seg_len == 2 && p[start] == '.' && p[start + 1] == '.') return -1;

        for (k = 0; k < seg_len; ++k)
            if (iscntrl((unsigned char)p[start + k])) return -1;

        if (p[i - 1] == '.' || p[i - 1] == ' ') return -1;
        if (is_win_reserved_name(p + start, seg_len)) return -1;
    }
    return 0;
}

/* L2：从 root 起逐段拼接，忽略 "." */
int join_under_root(const char *root, const char *url_path,
                           char *full, size_t fullsz)
{
    size_t used = strlen(root), i = 0;

    if (used >= fullsz) return -1;
    memcpy(full, root, used + 1);

    while (url_path[i] != '\0') {
        size_t start, seg_len;

        while (url_path[i] == '/') i++;
        if (url_path[i] == '\0') break;

        start = i;
        while (url_path[i] != '\0' && url_path[i] != '/') i++;
        seg_len = i - start;

        if (seg_len == 1 && url_path[start] == '.') continue;
        if (seg_len >= 256) return -1;

        if (used > 0 && full[used - 1] != PATH_SEP) {
            if (used + 1 + seg_len + 1 > fullsz) return -1;
            full[used++] = PATH_SEP;
        } else if (used + seg_len + 1 > fullsz) {
            return -1;
        }
        memcpy(full + used, url_path + start, seg_len);
        used += seg_len;
        full[used] = '\0';
    }
    return 0;
}

/* L3：_fullpath 规范化 + 大小写无关前缀与目录边界校验 */
int is_inside_root(const char *root, const char *candidate)
{
    char   absroot[2048], absfull[2048];
    size_t rl;

    if (canonicalize(root, absroot, sizeof(absroot)) != 0) return 0;
    if (canonicalize(candidate, absfull, sizeof(absfull)) != 0) return 0;

    rl = strlen(absroot);
    if (!str_ncaseeq(absfull, absroot, rl)) return 0;
    if (rl > 0 && absroot[rl - 1] == PATH_SEP) return 1;
    return (absfull[rl] == '\0' || absfull[rl] == PATH_SEP || absfull[rl] == '/');
}

int files_resolve(const FileServerConfig *cfg, const char *url_path,
                  char *full, size_t fullsz, char *mime, size_t mimesz)
{
    struct _stat st;
    FILE        *fp;

    if (check_path_segments(url_path) != 0) return 403;
    if (join_under_root(cfg->root, url_path, full, fullsz) != 0) return 403;
    if (!is_inside_root(cfg->root, full)) return 403;

    if (_stat(full, &st) != 0) return 404;

    if (IS_DIR(st)) {
        char         idx[2048];
        struct _stat ist;
        size_t       flen = strlen(full);
        const char  *sep  = (flen > 0 && full[flen - 1] == PATH_SEP) ? "" : "\\";

        if (cfg->index_file[0] != '\0' &&
            (size_t)snprintf(idx, sizeof(idx), "%s%s%s", full, sep, cfg->index_file) < sizeof(idx) &&
            _stat(idx, &ist) == 0 && IS_REG(ist)) {
            fp = fopen(idx, "rb");
            if (!fp) return 403;
            fclose(fp);
            snprintf(full, fullsz, "%s", idx);
            snprintf(mime, mimesz, "%s", mime_of(idx));
            return 0;
        }
        return 1;
    }

    if (!IS_REG(st)) return 403;

    fp = fopen(full, "rb");
    if (!fp) return 403;
    fclose(fp);

    snprintf(mime, mimesz, "%s", mime_of(full));
    return 0;
}

/* ---------------------------------------------------------------------------
 * 三、目录浏览 HTML 生成
 * --------------------------------------------------------------------------- */
void fmt_mtime(time_t t, char *buf, size_t n)
{
    struct tm tmv;
    if (localtime_s(&tmv, &t) != 0) { snprintf(buf, n, "-"); return; }
    strftime(buf, n, "%Y-%m-%d %H:%M", &tmv);
}

/* 简单选择排序：目录排在文件前，同类按名称升序 */
void sort_entries(DirEnt *ents, int n)
{
    int i, j;
    for (i = 0; i < n - 1; ++i) {
        int best = i;
        for (j = i + 1; j < n; ++j) {
            if (ents[j].is_dir != ents[best].is_dir) {
                if (ents[j].is_dir > ents[best].is_dir) best = j;
            } else if (strcmp(ents[j].name, ents[best].name) < 0) {
                best = j;
            }
        }
        if (best != i) {
            DirEnt tmp = ents[i];
            ents[i]    = ents[best];
            ents[best] = tmp;
        }
    }
}

int scan_dir(const char *full, DirEnt *ents, int cap)
{
    struct _finddata_t f;
    intptr_t           h;
    char               pattern[2048];
    size_t             flen = strlen(full);
    const char        *sep  = (flen > 0 && full[flen - 1] == PATH_SEP) ? "" : "\\";
    int                n = 0;

    snprintf(pattern, sizeof(pattern), "%s%s*", full, sep);
    h = _findfirst(pattern, &f);
    if (h == -1) return 0;

    do {
        struct _stat st;
        char         child[2048];

        if (strcmp(f.name, ".") == 0 || strcmp(f.name, "..") == 0) continue;
        if (n >= cap) break;

        snprintf(ents[n].name, sizeof(ents[n].name), "%s", f.name);
        ents[n].is_dir = (f.attrib & _A_SUBDIR) != 0;
        ents[n].size   = (long)f.size;

        snprintf(child, sizeof(child), "%s%s%s", full, sep, f.name);
        if (_stat(child, &st) == 0)
            fmt_mtime(st.st_mtime, ents[n].mtime, sizeof(ents[n].mtime));
        else
            snprintf(ents[n].mtime, sizeof(ents[n].mtime), "-");
        ++n;
    } while (_findnext(h, &f) == 0);

    _findclose(h);
    sort_entries(ents, n);
    return n;
}

void append_text(char *dst, size_t cap, size_t *used, const char *src)
{
    size_t len = strlen(src);
    if (*used + 1 >= cap) return;
    if (len > cap - 1 - *used) len = cap - 1 - *used;
    memcpy(dst + *used, src, len);
    *used += len;
    dst[*used] = '\0';
}

char *files_render_dir(const char *url_path, const char *full)
{
    DirEnt *ents = (DirEnt *)calloc(MAX_DIR_ENTRIES, sizeof(DirEnt));
    char   *html;
    size_t  cap, used = 0;
    int     n, i;
    char    base[HTTP_MAX_TARGET], base_enc[4096], esc[1024], row[8192];

    if (!ents) return NULL;
    n    = scan_dir(full, ents, MAX_DIR_ENTRIES);
    cap  = 8192 + (size_t)n * 4096;
    html = (char *)malloc(cap);
    if (!html) { free(ents); return NULL; }
    html[0] = '\0';

    /* 规范成单斜杠开头和结尾的 base（例如 "/sub/"） */
    {
        size_t j = 0, k = 0;
        while (url_path[j] != '\0' && k + 2 < sizeof(base)) {
            if (url_path[j] == '/' && k > 0 && base[k - 1] == '/') { j++; continue; }
            base[k++] = url_path[j++];
        }
        if (k == 0 || base[k - 1] != '/') base[k++] = '/';
        base[k] = '\0';
    }
    html_escape(base, esc, sizeof(esc));
    url_encode(base, base_enc, sizeof(base_enc));

    snprintf(row, sizeof(row),
        "<!DOCTYPE html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
        "<title>Index of %s</title><style>"
        "body{font-family:Consolas,'Microsoft YaHei',monospace;background:#fff;"
        "color:#24292f;max-width:900px;margin:40px auto;padding:0 20px}"
        "h1{font-size:22px;font-weight:600}a{color:#0969da;text-decoration:none}"
        "a:hover{text-decoration:underline}hr{border:0;border-top:1px solid #d0d7de}"
        "table{border-collapse:collapse;width:100%%;font-size:14px}"
        "td{padding:6px 12px;border-bottom:1px solid #f0f1f3}"
        "td.sz,td.tm{color:#8c959f;text-align:right;white-space:nowrap}"
        "small{color:#8c959f}</style></head><body>"
        "<h1>Index of %s</h1><hr><table>", esc, esc);
    append_text(html, cap, &used, row);

    if (strcmp(base, "/") != 0) {
        char   parent[HTTP_MAX_TARGET], parent_enc[HTTP_MAX_TARGET * 3];
        size_t l;
        snprintf(parent, sizeof(parent), "%s", base);
        l = strlen(parent);
        if (l > 1 && parent[l - 1] == '/') parent[l - 1] = '\0';
        {
            char *slash = strrchr(parent, '/');
            if (slash && slash != parent) *slash = '\0';
            else parent[1] = '\0';
        }
        url_encode(parent, parent_enc, sizeof(parent_enc));
        snprintf(row, sizeof(row),
            "<tr><td><a href=\"%s\">../</a></td><td class=\"sz\">-</td>"
            "<td class=\"tm\">-</td></tr>", parent_enc);
        append_text(html, cap, &used, row);
    }

    for (i = 0; i < n; ++i) {
        char name_enc[1024], name_esc[1600], link[5120], sizebuf[64];

        html_escape(ents[i].name, name_esc, sizeof(name_esc));
        url_encode(ents[i].name, name_enc, sizeof(name_enc));

        if (ents[i].is_dir)
            snprintf(sizebuf, sizeof(sizebuf), "-");
        else if (ents[i].size < 1024)
            snprintf(sizebuf, sizeof(sizebuf), "%ld B", ents[i].size);
        else
            snprintf(sizebuf, sizeof(sizebuf), "%.1f KB", ents[i].size / 1024.0);

        snprintf(link, sizeof(link), "%s%s%s", base_enc, name_enc,
                 ents[i].is_dir ? "/" : "");
        snprintf(row, sizeof(row),
            "<tr><td><a href=\"%s\">%s%s</a></td>"
            "<td class=\"sz\">%s</td><td class=\"tm\">%s</td></tr>",
            link, name_esc, ents[i].is_dir ? "/" : "", sizebuf, ents[i].mtime);
        append_text(html, cap, &used, row);
    }

    snprintf(row, sizeof(row),
        "</table><hr><small>MiniHttpd/2.0 · 共 %d 项 · C 语言课程大作业 第8题</small>"
        "</body></html>\n", n);
    append_text(html, cap, &used, row);

    free(ents);
    return html;
}

/* ---------------------------------------------------------------------------
 * 四、访问日志（多线程临界区加锁 + 立即刷盘）
 * --------------------------------------------------------------------------- */
FILE            *g_log   = NULL;
CRITICAL_SECTION g_log_lock;
int              g_log_ready = 0;

int log_init(const char *path)
{
    char now[64];
    g_log = fopen(path, "a");
    if (!g_log) {
        fprintf(stderr, "[log] 无法打开日志文件: %s\n", path);
        return -1;
    }
    InitializeCriticalSection(&g_log_lock);
    g_log_ready = 1;

    time_now(now, sizeof(now));
    fprintf(g_log, "# ---- MiniHttpd/2.0 启动 %s ----\n", now);
    fflush(g_log);
    return 0;
}

void log_close(void)
{
    if (!g_log_ready) return;
    EnterCriticalSection(&g_log_lock);
    if (g_log) { fflush(g_log); fclose(g_log); g_log = NULL; }
    g_log_ready = 0;
    LeaveCriticalSection(&g_log_lock);
    DeleteCriticalSection(&g_log_lock);
}

void log_access(const char *ip, const char *method, const char *path,
                int status, long bytes)
{
    char now[64];
    if (!g_log_ready) return;

    time_now(now, sizeof(now));
    EnterCriticalSection(&g_log_lock);
    if (g_log) {
        fprintf(g_log, "%s | %s | %s %s | %d | %ld\n",
                now, ip, method, path, status, bytes);
        fflush(g_log);
    }
    LeaveCriticalSection(&g_log_lock);
}

/* ---------------------------------------------------------------------------
 * 五、访问统计页 /stats（扩展项 4：总请求数 + 热门页面 Top10）
 * --------------------------------------------------------------------------- */
#define MAX_STAT_PATHS 512

typedef struct {
    char path[256];
    long count;
} StatEntry;

long             g_total_requests = 0;
StatEntry        g_stats[MAX_STAT_PATHS];
int              g_stat_count     = 0;
CRITICAL_SECTION g_stat_lock;
int              g_stat_ready     = 0;

void stats_init(void)
{
    InitializeCriticalSection(&g_stat_lock);
    g_total_requests = 0;
    g_stat_count     = 0;
    g_stat_ready     = 1;
}

void stats_close(void)
{
    if (!g_stat_ready) return;
    g_stat_ready = 0;
    DeleteCriticalSection(&g_stat_lock);
}

void stats_record(const char *path)
{
    int i;
    if (!g_stat_ready || !path) return;

    EnterCriticalSection(&g_stat_lock);
    g_total_requests++;
    for (i = 0; i < g_stat_count; ++i) {
        if (strcmp(g_stats[i].path, path) == 0) {
            g_stats[i].count++;
            LeaveCriticalSection(&g_stat_lock);
            return;
        }
    }
    if (g_stat_count < MAX_STAT_PATHS) {
        snprintf(g_stats[g_stat_count].path, sizeof(g_stats[g_stat_count].path),
                 "%s", path);
        g_stats[g_stat_count].count = 1;
        g_stat_count++;
    }
    LeaveCriticalSection(&g_stat_lock);
}

/* 简单选择排序：按访问次数降序，次数相同按路径升序 */
void sort_stats(StatEntry *arr, int n)
{
    int i, j;
    for (i = 0; i < n - 1; ++i) {
        int best = i;
        for (j = i + 1; j < n; ++j) {
            if (arr[j].count != arr[best].count) {
                if (arr[j].count > arr[best].count) best = j;
            } else if (strcmp(arr[j].path, arr[best].path) < 0) {
                best = j;
            }
        }
        if (best != i) {
            StatEntry tmp = arr[i];
            arr[i]        = arr[best];
            arr[best]     = tmp;
        }
    }
}

char *stats_render_html(void)
{
    StatEntry *snap = NULL;
    long       total = 0;
    int        n = 0, top, i;
    size_t     cap = 16384, used = 0;
    char      *html;
    char       row[2048];

    if (g_stat_ready) {
        EnterCriticalSection(&g_stat_lock);
        total = g_total_requests;
        n     = g_stat_count;
        if (n > 0) {
            snap = (StatEntry *)malloc((size_t)n * sizeof(StatEntry));
            if (snap) memcpy(snap, g_stats, (size_t)n * sizeof(StatEntry));
            else n = 0;
        }
        LeaveCriticalSection(&g_stat_lock);
    }

    if (n > 1) sort_stats(snap, n);
    top = (n < 10) ? n : 10;

    html = (char *)malloc(cap);
    if (!html) { free(snap); return NULL; }
    html[0] = '\0';

    snprintf(row, sizeof(row),
        "<!DOCTYPE html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
        "<title>访问统计 · MiniHttpd</title><style>"
        "body{font-family:Consolas,'Microsoft YaHei',monospace;background:#f6f8fa;"
        "color:#24292f;max-width:860px;margin:40px auto;padding:0 20px}"
        ".card{background:#fff;border:1px solid #d0d7de;border-radius:10px;padding:24px}"
        "h1{margin:0 0 8px;font-size:24px}.num{font-size:32px;color:#0969da;font-weight:700}"
        "table{border-collapse:collapse;width:100%%;margin-top:16px;font-size:14px}"
        "th,td{padding:8px 12px;border-bottom:1px solid #eaeef2;text-align:left}"
        "th.cnt,td.cnt{text-align:right}a{color:#0969da;text-decoration:none}"
        "a:hover{text-decoration:underline}small{color:#8c959f}</style></head><body>"
        "<div class=\"card\"><h1>服务器访问统计（/stats）</h1>"
        "<p>总请求数：<span class=\"num\">%ld</span>（已统计不同路径 %d 个）</p>"
        "<h2>热门页面 Top 10</h2>"
        "<table><tr><th>排名</th><th>请求路径</th><th class=\"cnt\">访问次数</th></tr>",
        total, n);
    append_text(html, cap, &used, row);

    if (top == 0) {
        append_text(html, cap, &used,
            "<tr><td colspan=\"3\">暂无访问记录</td></tr>");
    } else {
        for (i = 0; i < top; ++i) {
            char esc[512], enc[768];
            html_escape(snap[i].path, esc, sizeof(esc));
            url_encode(snap[i].path, enc, sizeof(enc));
            snprintf(row, sizeof(row),
                "<tr><td>#%d</td><td><a href=\"%s\">%s</a></td>"
                "<td class=\"cnt\">%ld</td></tr>",
                i + 1, enc, esc, snap[i].count);
            append_text(html, cap, &used, row);
        }
    }

    snprintf(row, sizeof(row),
        "</table><p style=\"margin-top:20px\"><a href=\"/\">← 返回首页</a></p>"
        "<small>MiniHttpd/2.0 · 扩展功能 /stats 实时统计</small></div></body></html>\n");
    append_text(html, cap, &used, row);

    free(snap);
    return html;
}

/* ---------------------------------------------------------------------------
 * 六、在线留言板 /guestbook（扩展项 2：POST 表单提交与持久化展示）
 * --------------------------------------------------------------------------- */
#define MAX_GUEST_ITEMS 100

typedef struct {
    char time_str[32];
    char name[64];
    char msg[512];
} GuestEntry;

char             g_gb_path[1024] = "guestbook.txt";
CRITICAL_SECTION g_gb_lock;
int              g_gb_ready      = 0;

/* 清洗字段中的换行与制表符，保证文本文件每条留言严格占一行 */
void clean_gb_field(const char *in, char *out, size_t outsz)
{
    size_t i, o = 0;
    if (!in || !out || outsz == 0) return;

    while (*in == ' ' || *in == '\t' || *in == '\r' || *in == '\n') ++in;
    for (i = 0; in[i] != '\0' && o + 1 < outsz; ++i) {
        char c = in[i];
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';
        out[o++] = c;
    }
    while (o > 0 && out[o - 1] == ' ') --o;
    out[o] = '\0';
}

int guestbook_init(const char *path)
{
    if (path && path[0] != '\0')
        snprintf(g_gb_path, sizeof(g_gb_path), "%s", path);
    InitializeCriticalSection(&g_gb_lock);
    g_gb_ready = 1;
    return 0;
}

void guestbook_close(void)
{
    if (!g_gb_ready) return;
    g_gb_ready = 0;
    DeleteCriticalSection(&g_gb_lock);
}

int guestbook_add(const char *name, const char *msg)
{
    char  clean_name[64];
    char  clean_msg[512];
    char  now[32];
    FILE *fp;

    if (!g_gb_ready) return -1;
    clean_gb_field(name ? name : "", clean_name, sizeof(clean_name));
    clean_gb_field(msg ? msg : "", clean_msg, sizeof(clean_msg));

    if (clean_msg[0] == '\0') return -1;
    if (clean_name[0] == '\0') snprintf(clean_name, sizeof(clean_name), "匿名访客");
    time_now(now, sizeof(now));

    EnterCriticalSection(&g_gb_lock);
    fp = fopen(g_gb_path, "a");
    if (fp) {
        fprintf(fp, "%s\t%s\t%s\n", now, clean_name, clean_msg);
        fflush(fp);
        fclose(fp);
    }
    LeaveCriticalSection(&g_gb_lock);
    return fp ? 0 : -1;
}

char *guestbook_render_html(void)
{
    GuestEntry *items = NULL;
    int         count = 0, i;
    size_t      cap = 32768, used = 0;
    char       *html;
    char        row[2048];

    items = (GuestEntry *)malloc((size_t)MAX_GUEST_ITEMS * sizeof(GuestEntry));
    if (!items) return NULL;

    if (g_gb_ready) {
        FILE *fp;
        EnterCriticalSection(&g_gb_lock);
        fp = fopen(g_gb_path, "r");
        if (fp) {
            char line[1024];
            while (fgets(line, sizeof(line), fp) != NULL) {
                char *t1, *t2, *nl;
                nl = strchr(line, '\n');
                if (nl) *nl = '\0';
                nl = strchr(line, '\r');
                if (nl) *nl = '\0';

                t1 = strchr(line, '\t');
                if (!t1) continue;
                *t1 = '\0';
                t2 = strchr(t1 + 1, '\t');
                if (!t2) continue;
                *t2 = '\0';

                if (count < MAX_GUEST_ITEMS) {
                    snprintf(items[count].time_str, sizeof(items[count].time_str), "%.31s", line);
                    snprintf(items[count].name, sizeof(items[count].name), "%.63s", t1 + 1);
                    snprintf(items[count].msg, sizeof(items[count].msg), "%.511s", t2 + 1);
                    count++;
                } else {
                    memmove(items, items + 1, (size_t)(MAX_GUEST_ITEMS - 1) * sizeof(GuestEntry));
                    snprintf(items[MAX_GUEST_ITEMS - 1].time_str,
                             sizeof(items[MAX_GUEST_ITEMS - 1].time_str), "%.31s", line);
                    snprintf(items[MAX_GUEST_ITEMS - 1].name,
                             sizeof(items[MAX_GUEST_ITEMS - 1].name), "%.63s", t1 + 1);
                    snprintf(items[MAX_GUEST_ITEMS - 1].msg,
                             sizeof(items[MAX_GUEST_ITEMS - 1].msg), "%.511s", t2 + 1);
                }
            }
            fclose(fp);
        }
        LeaveCriticalSection(&g_gb_lock);
    }

    html = (char *)malloc(cap);
    if (!html) { free(items); return NULL; }
    html[0] = '\0';

    snprintf(row, sizeof(row),
        "<!DOCTYPE html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
        "<title>在线留言板 · MiniHttpd</title><style>"
        "body{font-family:Consolas,'Microsoft YaHei',monospace;background:#f6f8fa;"
        "color:#24292f;max-width:860px;margin:40px auto;padding:0 20px}"
        ".card{background:#fff;border:1px solid #d0d7de;border-radius:10px;padding:24px;margin-bottom:20px}"
        "h1{margin:0 0 8px;font-size:24px}h2{margin:0 0 12px;font-size:18px}"
        "label{display:block;font-size:13px;color:#57606a;margin:10px 0 4px}"
        "input,textarea{width:100%%;box-sizing:border-box;padding:8px 10px;border:1px solid #d0d7de;"
        "border-radius:6px;font-family:inherit;font-size:14px}"
        "button{margin-top:12px;padding:8px 20px;background:#0969da;color:#fff;border:0;"
        "border-radius:6px;font-size:14px;cursor:pointer}button:hover{background:#0550ae}"
        ".item{padding:12px 0;border-bottom:1px solid #eaeef2}"
        ".meta{font-size:12px;color:#57606a;margin-bottom:4px}"
        ".meta b{color:#24292f;font-size:14px}.content{font-size:14px;word-break:break-all}"
        "a{color:#0969da;text-decoration:none}a:hover{text-decoration:underline}"
        "small{color:#8c959f}</style></head><body>"
        "<div class=\"card\"><h1>在线留言板（POST /guestbook）</h1>"
        "<form method=\"POST\" action=\"/guestbook\">"
        "<label for=\"name\">昵称（选填，留空默认匿名访客）</label>"
        "<input id=\"name\" name=\"name\" maxlength=\"40\" placeholder=\"例如：701 同学\">"
        "<label for=\"message\">留言内容（必填）</label>"
        "<textarea id=\"message\" name=\"message\" rows=\"3\" maxlength=\"300\" required "
        "placeholder=\"输入一句话测试 POST 表单提交与 HTML 转义...\"></textarea>"
        "<button type=\"submit\">提交留言</button></form></div>"
        "<div class=\"card\"><h2>最新留言（共 %d 条）</h2>",
        count);
    append_text(html, cap, &used, row);

    if (count == 0) {
        append_text(html, cap, &used, "<p style=\"color:#57606a\">暂无留言，欢迎抢占沙发！</p>");
    } else {
        for (i = count - 1; i >= 0; --i) {
            char t_esc[64], n_esc[256], m_esc[1536];
            html_escape(items[i].time_str, t_esc, sizeof(t_esc));
            html_escape(items[i].name, n_esc, sizeof(n_esc));
            html_escape(items[i].msg, m_esc, sizeof(m_esc));
            snprintf(row, sizeof(row),
                "<div class=\"item\"><div class=\"meta\"><b>%s</b> · %s</div>"
                "<div class=\"content\">%s</div></div>",
                n_esc, t_esc, m_esc);
            append_text(html, cap, &used, row);
        }
    }

    snprintf(row, sizeof(row),
        "<p style=\"margin-top:20px\"><a href=\"/\">← 返回首页</a> &nbsp;|&nbsp; "
        "<a href=\"/stats\">查看访问统计 →</a></p>"
        "<small>MiniHttpd/2.0 · 扩展功能 POST 表单留言板（所有输入均经 html_escape 转义）</small>"
        "</div></body></html>\n");
    append_text(html, cap, &used, row);

    free(items);
    return html;
}
