package com.secbox.tool;

import java.io.File;
import java.io.FileOutputStream;
import java.net.URL;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 页面静态分析：只看这一次 GET 拿回来的东西。
 * 不探测路径、不发注入、不猜口令——对方只会看到一次普通访问。
 * 站点体检会把它拼进去跑，不需要单独按钮。
 */
public final class WebStatic {

    public interface Cb {
        void line(String s);
        void done();
    }

    private static final Pattern ATTR = Pattern.compile("([a-zA-Z-:]+)\\s*=\\s*[\"']([^\"']*)[\"']");
    private static final Pattern COMMENT = Pattern.compile("<!--(.*?)-->", Pattern.DOTALL);
    private static final Pattern MAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");
    private static final Pattern IP4 = Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
    private static final Pattern HTTPRES = Pattern.compile("(?:src|href|action)\\s*=\\s*[\"'](http://[^\"']+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern SCRIPT_SRC = Pattern.compile("<script[^>]+src\\s*=\\s*[\"']([^\"']+)[\"'][^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern FORM = Pattern.compile("<form[^>]*>.*?</form>", Pattern.DOTALL | Pattern.CASE_INSENSITIVE);

    private WebStatic() { }

    /** 独立跑：抓一次，打印，收工（给命令行或以后单页用法留的）。 */
    public static void run(final android.content.Context ctx, final String raw, final Cb cb) {
        new Thread(new Runnable() {
            public void run() {
                try {
                    String url = raw.trim().startsWith("http") ? raw.trim() : "https://" + raw.trim();
                    Fetcher.Resp page = Fetcher.get(url, 20000, null);
                    if (page.code <= 0) {
                        cb.line("打不开：" + page.err);
                    } else {
                        for (String l : checks(page, url)) cb.line(l);
                        save(ctx, hostOf(url), page.body, join(checks(page, url)));
                    }
                } catch (Exception e) {
                    cb.line("出错：" + e.getClass().getSimpleName());
                } finally {
                    cb.done();
                }
            }
        }).start();
    }

    /** 体检流程里直接调：返回要打印的行，不另外发请求。 */
    public static List<String> checks(Fetcher.Resp page, String url) {
        List<String> out = new ArrayList<String>();
        if (page == null || page.code <= 0) return out;
        String html = page.body == null ? "" : page.body;
        // 1. 安全头
        out.add("== 安全响应头");
        String[][] heads = {
                {"strict-transport-security", "HSTS"},
                {"content-security-policy", "CSP"},
                {"x-frame-options", "防点击劫持"},
                {"x-content-type-options", "防 MIME 嗅探"},
                {"referrer-policy", "Referrer 策略"},
        };
        int missing = 0;
        for (String[] h : heads) {
            String v = page.headers.get(h[0]);
            if (v == null || v.length() == 0) { missing++; out.add("  " + h[1] + "：缺失"); }
            else out.add("  " + h[1] + "：有（" + cut(v, 60) + "）");
        }
        out.add("  小结：缺 " + missing + " 项（是配置问题，不是漏洞）");

        // 2. Cookie
        out.add("== Cookie");
        String sc = page.headers.get("set-cookie");
        if (sc == null) out.add("  页面没设 Cookie");
        else {
            String low = sc.toLowerCase();
            out.add("  " + cut(sc, 80));
            out.add("  HttpOnly：" + (low.contains("httponly") ? "有" : "缺") + " · Secure：" + (low.contains("; secure") || low.startsWith("secure") ? "有" : "缺") + " · SameSite：" + (low.contains("samesite") ? "有" : "缺"));
        }

        // 3. 混合内容
        out.add("== 混合内容");
        if (url.startsWith("https")) {
            Set<String> mixed = new LinkedHashSet<String>();
            Matcher m = HTTPRES.matcher(html);
            while (m.find() && mixed.size() < 10) mixed.add(m.group(1));
            if (mixed.isEmpty()) out.add("  HTTPS 页面里没有 http:// 资源");
            else for (String s : mixed) out.add("  " + cut(s, 70));
        } else out.add("  页面本身是 http，跳过");

        // 4. 第三方脚本
        out.add("== 外部脚本");
        Set<String> ex = new LinkedHashSet<String>();
        Matcher sm = SCRIPT_SRC.matcher(html);
        while (sm.find() && ex.size() < 15) {
            String s = sm.group(1);
            if (s.startsWith("http") || s.startsWith("//")) ex.add(cut(s, 80));
        }
        if (ex.isEmpty()) out.add("  没有外链脚本（全内联）");
        else for (String s : ex) out.add("  " + s);

        // 5. SRI
        int scripts = count(html, "<script");
        int sri = 0;
        Matcher im = Pattern.compile("<script[^>]+integrity\\s*=", Pattern.CASE_INSENSITIVE).matcher(html);
        while (im.find()) sri++;
        out.add("== 脚本完整性");
        out.add("  <script> 共 " + scripts + " 个，带 SRI 的 " + sri + " 个");

        // 6. 表单
        out.add("== 表单");
        Matcher fm = FORM.matcher(html);
        int forms = 0;
        while (fm.find() && forms < 5) {
            forms++;
            String f = fm.group();
            boolean post = f.toLowerCase().contains("method=\"post\"") || f.toLowerCase().contains("method='post'");
            boolean csrf = f.toLowerCase().matches("(?s).*(csrf|_token|authenticity_token).*");
            boolean pw = f.toLowerCase().contains("type=\"password\"") || f.toLowerCase().contains("type='password'");
            out.add("  表单 " + forms + "：" + (post ? "POST" : "GET/未写") + (pw ? " · 含密码框" : "") + (csrf ? " · 有 csrf 字段" : " · 没看到 csrf 字段"));
        }
        if (forms == 0) out.add("  页面里没有表单");

        // 7. 技术指纹
        out.add("== 技术痕迹");
        String[][] tech = {
                {"WordPress", "wp-content|wp-includes"},
                {"jQuery", "jquery"},
                {"React", "react|__NEXT_DATA__"},
                {"Vue", "vue\\.js|__NUXT__"},
                {"Bootstrap", "bootstrap"},
                {"Google Analytics", "googletagmanager|gtag\\("},
                {"Cloudflare", "cloudflare"},
        };
        String low = html.toLowerCase();
        int hit = 0;
        for (String[] t : tech) {
            if (Pattern.compile(t[1]).matcher(low).find()) { out.add("  " + t[0]); hit++; }
        }
        if (hit == 0) out.add("  没认出明显的框架");
        String gen = attr(html, "meta", "generator");
        if (gen != null) out.add("  generator：" + gen);

        // 8. 注释里的东西
        out.add("== 注释与泄露");
        Set<String> mails = new LinkedHashSet<String>();
        Matcher cm = COMMENT.matcher(html);
        while (cm.find()) {
            Matcher mm = MAIL.matcher(cm.group(1));
            while (mm.find() && mails.size() < 5) mails.add(mm.group());
        }
        if (mails.isEmpty()) out.add("  注释里没有邮箱");
        else for (String s : mails) out.add("  邮箱：" + s);
        Set<String> ips = new LinkedHashSet<String>();
        Matcher pm = IP4.matcher(html);
        while (pm.find() && ips.size() < 5) {
            String ip = pm.group();
            if (!ip.startsWith("0.") && !ip.startsWith("127.") && !ip.startsWith("255.")) ips.add(ip);
        }
        if (!ips.isEmpty()) for (String s : ips) out.add("  页面里出现 IP：" + s);

        // 9. 结构
        out.add("== 结构");
        out.add("  标题：" + (textOf(html, "title") == null ? "没有" : cut(textOf(html, "title"), 60)));
        out.add("  <script> " + scripts + " · 外链脚本 " + ex.size() + " · 注释 " + count(html, "<!--"));


        out.add("");
        out.add("（以上全部来自这一次 GET，没有探测任何路径）");
        return out;
    }

    private static String join(List<String> ls) {
        StringBuilder sb = new StringBuilder();
        for (String s : ls) sb.append(s).append("\n");
        return sb.toString();
    }

    private static void save(android.content.Context ctx, String domain, String html, String report) {
        if (ctx == null) return;
        try {
            File out = new File(ctx.getExternalFilesDir(null), "SecBox/" + domain);
            out.mkdirs();
            FileOutputStream f1 = new FileOutputStream(new File(out, "index.html"));
            f1.write(html.getBytes("UTF-8"));
            f1.close();
            FileOutputStream f2 = new FileOutputStream(new File(out, "静态分析.md"));
            f2.write(report.getBytes("UTF-8"));
            f2.close();
        } catch (Exception ignored) { }
    }

    private static int count(String s, String sub) {
        int n = 0, i = 0;
        while ((i = s.indexOf(sub, i)) >= 0) { n++; i += sub.length(); }
        return n;
    }

    private static String cut(String s, int n) {
        if (s == null) return "";
        s = s.replace("\n", " ").trim();
        return s.length() > n ? s.substring(0, n) + "…" : s;
    }

    private static String hostOf(String u) {
        try { return new URL(u).getHost(); } catch (Exception e) { return u; }
    }

    private static String textOf(String html, String tag) {
        Matcher m = Pattern.compile("<" + tag + "[^>]*>(.*?)</" + tag + ">", Pattern.DOTALL | Pattern.CASE_INSENSITIVE).matcher(html);
        return m.find() ? m.group(1).trim() : null;
    }

    private static String attr(String html, String tag, String name) {
        Matcher m = Pattern.compile("<" + tag + "[^>]*>", Pattern.CASE_INSENSITIVE).matcher(html);
        while (m.find()) {
            Matcher am = ATTR.matcher(m.group());
            while (am.find()) if (am.group(1).equalsIgnoreCase(name)) return am.group(2);
        }
        return null;
    }
}
