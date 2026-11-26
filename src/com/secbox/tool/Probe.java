package com.secbox.tool;

/** 探测规则引擎：不需要任何 AI，判据全在这。 */
public final class Probe {

    public static class Result {
        public String param = "";
        public boolean errHit, boolHit, timeHit;
        public String signature = "";
        public int diff;
        public long delay;
        public String db = "";
        public String advice = "";
    }

    private static final String[] DB_SIGS = {
        "you have an error in your sql syntax|MySQL",
        "warning: mysql|MySQL",
        "mysql_fetch|MySQL",
        "unclosed quotation mark|SQL Server",
        "microsoft ole db|SQL Server",
        "odbc sql server driver|SQL Server",
        "pg_query|PostgreSQL",
        "postgresql|PostgreSQL",
        "ora-0|Oracle",
        "oracle|Oracle",
        "sqlite error|SQLite",
        "sql error|SQLite",
        "unrecognized token|SQLite",
        "sqlstate|通用"
    };

    private static final String[] WAF_SIGS = {
        "cloudflare", "aliyun", "安全狗", "waf", "拦截", "forbidden", "access denied",
        "请求被拒绝", "405", "406"
    };

    private Probe() {
    }

    public static Result test(String url, String param, String relay, int timeout) {
        Result r = new Result();
        r.param = param;
        Fetcher.Resp base = Fetcher.get(url, timeout, relay);
        if (base.code <= 0) {
            r.advice = "基线都没通：" + base.err;
            return r;
        }

        // 1) 报错型
        String[] errs = {"'", "\"", "')", "\\"};
        for (int i = 0; i < errs.length && !r.errHit; i++) {
            Fetcher.Resp x = Fetcher.get(withParam(url, param, errs[i]), timeout, relay);
            String low = x.body.toLowerCase();
            for (int k = 0; k < DB_SIGS.length; k++) {
                String[] kv = DB_SIGS[k].split("\\|");
                if (low.indexOf(kv[0]) >= 0) {
                    r.errHit = true;
                    r.signature = kv[0];
                    r.db = kv[1];
                    break;
                }
            }
        }

        // 2) 布尔型（两轮取最小差值）
        int minDiff = Integer.MAX_VALUE;
        for (int i = 0; i < 2; i++) {
            Fetcher.Resp t = Fetcher.get(withParam(url, param, "1' AND '1'='1"), timeout, relay);
            Fetcher.Resp f = Fetcher.get(withParam(url, param, "1' AND '1'='2"), timeout, relay);
            if (t.code <= 0 || f.code <= 0) continue;
            minDiff = Math.min(minDiff, Math.abs(t.body.length() - f.body.length()));
        }
        r.diff = minDiff == Integer.MAX_VALUE ? 0 : minDiff;
        r.boolHit = minDiff != Integer.MAX_VALUE && minDiff >= 32;

        // 3) 时间型（基线三次取最小）
        long best = Long.MAX_VALUE;
        for (int i = 0; i < 3; i++) {
            long m = Fetcher.get(withParam(url, param, "1"), timeout, relay).ms;
            if (m > 0) best = Math.min(best, m);
        }
        long t0 = System.currentTimeMillis();
        Fetcher.get(withParam(url, param, "1' AND SLEEP(3)-- -"), timeout + 3000, relay);
        r.delay = System.currentTimeMillis() - t0 - (best == Long.MAX_VALUE ? 0 : best);
        r.timeHit = r.delay > 2000;

        r.advice = advise(r, base.code);
        return r;
    }

    private static String advise(Result r, int code) {
        if (r.errHit) return "报错型命中（" + r.db + "）：参数被直接拼进 SQL。修法：预编译/参数化查询，关掉错误回显。";
        if (r.boolHit) return "布尔型命中（长度差 " + r.diff + "）：真假条件响应不同。修法：参数化查询 + 统一错误页。";
        if (r.timeHit) return "时间型命中（延迟 " + r.delay + "ms）：SLEEP 生效。修法：参数化查询，别让数据库执行拼接内容。";
        if (code == 403 || code == 406 || code == 429) return "被拦了（" + code + "）：可能有 WAF 或限流，换参数再试。";
        return "未命中：可能已做过滤、参数不在 GET 里，或需要登录态。";
    }

    public static boolean looksWaf(String body) {
        if (body == null) return false;
        String low = body.toLowerCase();
        for (int i = 0; i < WAF_SIGS.length; i++) if (low.indexOf(WAF_SIGS[i]) >= 0) return true;
        return false;
    }

    private static String withParam(String base, String key, String value) {
        try {
            String v = java.net.URLEncoder.encode(value, "UTF-8");
            int q = base.indexOf('?');
            if (q < 0) return base + "?" + key + "=" + v;
            String head = base.substring(0, q);
            String query = base.substring(q + 1);
            StringBuilder sb = new StringBuilder(head).append("?");
            boolean replaced = false;
            String[] parts = query.split("&");
            for (int i = 0; i < parts.length; i++) {
                if (i > 0) sb.append("&");
                int eq = parts[i].indexOf('=');
                String k = eq < 0 ? parts[i] : parts[i].substring(0, eq);
                if (k.equals(key)) {
                    sb.append(key).append("=").append(v);
                    replaced = true;
                } else {
                    sb.append(parts[i]);
                }
            }
            if (!replaced) sb.append("&").append(key).append("=").append(v);
            return sb.toString();
        } catch (Exception e) {
            return base;
        }
    }
}