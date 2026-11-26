package com.secbox.tool;

import java.net.URI;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 参数自动解析：查询串、链接、表单（含隐藏域）、JS 端点、JSON 响应键。
 * 纯本地字符串处理，不联网、不引第三方库。
 */
public final class ParamParser {

    public static final class Param {
        public final String name;
        public final String where;
        public final String sample;

        public Param(String name, String where, String sample) {
            this.name = name;
            this.where = where;
            this.sample = sample == null ? "" : sample;
        }

        public String label() {
            String v = sample.length() > 16 ? sample.substring(0, 16) + "…" : sample;
            return name + "  [" + where + "]" + (v.length() > 0 ? " =" + v : "");
        }
    }

    private static final int FLAG = Pattern.CASE_INSENSITIVE;
    private static final int MAX = 200;

    private static final Pattern LINK_Q = Pattern.compile("(?:href|src|action)\\s*=\\s*[\"']([^\"'\\s]{0,300}\\?[^\"'\\s]{0,400})[\"']", FLAG);
    private static final Pattern INPUT = Pattern.compile("<input\\b[^>]{0,600}>", FLAG);
    private static final Pattern NAME_ATTR = Pattern.compile("\\bname\\s*=\\s*[\"']([^\"']{1,60})[\"']", FLAG);
    private static final Pattern VALUE_ATTR = Pattern.compile("\\bvalue\\s*=\\s*[\"']([^\"']{0,120})[\"']", FLAG);
    private static final Pattern TYPE_ATTR = Pattern.compile("\\btype\\s*=\\s*[\"']([^\"']{1,20})[\"']", FLAG);
    private static final Pattern JS_CALL = Pattern.compile("(?:fetch\\s*\\(|axios\\s*\\.\\s*(?:get|post|put|delete)\\s*\\(|url\\s*:\\s*)[\"']([^\"'\\s]{2,300})[\"']", FLAG);
    private static final Pattern JSON_KEY = Pattern.compile("\"([A-Za-z_][A-Za-z0-9_]{0,40})\"\\s*:");
    private static final Pattern SCRIPT_BLOCK = Pattern.compile("<script\\b[^>]*>(.{0,200000}?)</script>", FLAG | Pattern.DOTALL);
    private static final Pattern SCRIPT_QUERY = Pattern.compile("[\"']((?:https?://[^\"'\\s]+|/[^\"'\\s]*)?\\?[^\"'\\s]{1,300})[\"']", FLAG);
    private static final Pattern HASH_ROUTE = Pattern.compile("#/[^\"'\\s]{0,100}\\?[^\"'\\s]{1,200}", FLAG);
    private static final Pattern SKIP_EXT = Pattern.compile("\\.(png|jpe?g|gif|svg|webp|ico|css|js|woff2?|ttf|mp4|webm)(\\?|$)", FLAG);

    private ParamParser() {
    }

    public static List<Param> parse(String pageUrl, String body) {
        Map<String, Param> out = new LinkedHashMap<String, Param>();
        addQuery(out, pageUrl, "查询串");
        String page = clip(body);
        if (page.length() > 0) {
            Matcher m = LINK_Q.matcher(page);
            int n = 0;
            while (m.find() && n < 40) {
                addQuery(out, m.group(1), "链接");
                n++;
            }
            Matcher mi = INPUT.matcher(page);
            int k = 0;
            while (mi.find() && k < 60) {
                String tag = mi.group();
                String name = attr(NAME_ATTR, tag);
                if (name.length() > 0) {
                    String type = attr(TYPE_ATTR, tag);
                    String where = type.equalsIgnoreCase("hidden") ? "隐藏域" : "表单";
                    put(out, new Param(name, where, attr(VALUE_ATTR, tag)));
                }
                k++;
            }
            Matcher ms = SCRIPT_BLOCK.matcher(page);
            int sc = 0;
            while (ms.find() && sc < 12) {
                String js = ms.group(1);
                Matcher mq = SCRIPT_QUERY.matcher(js);
                int qn = 0;
                while (mq.find() && qn < 30) {
                    addQuery(out, mq.group(1), "脚本");
                    qn++;
                }
                Matcher mk = JSON_KEY.matcher(js);
                int kn = 0;
                while (mk.find() && kn < 40) {
                    put(out, new Param(mk.group(1), "JSON", ""));
                    kn++;
                }
                Matcher mh = HASH_ROUTE.matcher(js);
                int hn = 0;
                while (mh.find() && hn < 10) {
                    addQuery(out, mh.group(0), "Hash");
                    hn++;
                }
                sc++;
            }
            String trimmed = page.trim();
            if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                Matcher mj = JSON_KEY.matcher(page);
                int q = 0;
                while (mj.find() && q < 80) {
                    put(out, new Param(mj.group(1), "JSON", ""));
                    q++;
                }
            }
            List<String> eps = endpoints(pageUrl, page);
            for (int i = 0; i < eps.size(); i++) addQuery(out, eps.get(i), "JS端点");
        }
        return new ArrayList<Param>(out.values());
    }

    /** 页面里出现的接口地址（fetch/axios/url 字面量），已转绝对路径。 */
    public static List<String> endpoints(String pageUrl, String body) {
        List<String> eps = new ArrayList<String>();
        String page = clip(body);
        if (page.length() == 0) return eps;
        Matcher m = JS_CALL.matcher(page);
        int n = 0;
        while (m.find() && n < 20) {
            String raw = m.group(1);
            if (raw.startsWith("data:") || raw.startsWith("#") || raw.startsWith("javascript:")) continue;
            if (SKIP_EXT.matcher(raw).find()) continue;
            eps.add(resolve(pageUrl, raw));
            n++;
        }
        return eps;
    }

    private static void addQuery(Map<String, Param> out, String url, String where) {
        String qs = queryOf(url);
        if (qs.length() == 0) return;
        String[] parts = qs.split("&");
        for (int i = 0; i < parts.length; i++) {
            String pair = parts[i];
            if (pair.length() == 0) continue;
            int eq = pair.indexOf('=');
            String k = eq < 0 ? pair : pair.substring(0, eq);
            String v = eq < 0 ? "" : pair.substring(eq + 1);
            k = dec(k);
            v = dec(v);
            if (k.length() == 0 || k.length() > 60) continue;
            put(out, new Param(k, where, v));
        }
    }

    private static String queryOf(String url) {
        int q = url.indexOf('?');
        if (q < 0) return "";
        String qs = url.substring(q + 1);
        int h = qs.indexOf('#');
        if (h >= 0) qs = qs.substring(0, h);
        return qs;
    }

    private static String clip(String body) {
        if (body == null) return "";
        return body.length() > 400000 ? body.substring(0, 400000) : body;
    }

    private static String dec(String s) {
        try {
            return URLDecoder.decode(s, "UTF-8");
        } catch (Exception e) {
            return s;
        }
    }

    private static String attr(Pattern p, String tag) {
        Matcher m = p.matcher(tag);
        return m.find() ? m.group(1).trim() : "";
    }

    private static void put(Map<String, Param> out, Param p) {
        if (junk(p.name)) return;                       // 哈希、构建 ID 不是参数
        String key = p.name + "|" + p.where;
        if (out.size() < MAX && !out.containsKey(key)) out.put(key, p);
    }

    /** 页面里大量 name="..." 是构建哈希/资源 ID，不是查询参数，别拿去探测。 */
    private static boolean junk(String n) {
        if (n == null) return true;
        String s = n.trim();
        if (s.length() == 0 || s.length() > 60) return true;
        if (s.matches("[0-9a-fA-F]{16,}")) return true;          // 32/40/64 位哈希、构建 ID
        if (s.matches("[0-9]{6,}")) return true;                  // 纯数字
        if (s.indexOf('/') >= 0 || s.indexOf(' ') >= 0 || s.indexOf('=') >= 0) return true;
        return false;
    }

    private static String resolve(String base, String ref) {
        try {
            return new URI(base).resolve(ref).toString();
        } catch (Exception e) {
            return ref;
        }
    }
}
