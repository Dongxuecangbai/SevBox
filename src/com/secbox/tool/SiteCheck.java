package com.secbox.tool;

import android.content.Context;

import java.io.File;
import java.io.FileOutputStream;
import java.net.InetAddress;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** 站点体检内核：主界面直接调，结果逐行回调。 */
public final class SiteCheck {

    public interface Cb {
        void line(String s);
        void done();
    }

    private SiteCheck() { }

    public static void run(final Context ctx, final String raw, final Cb cb) {
        new Thread(new Runnable() {
            public void run() {
                try { check(ctx, raw, cb); }
                catch (Exception e) { cb.line("出错：" + e.getMessage()); }
                cb.done();
            }
        }).start();
    }

    static String domainOf(String input) {
        String s = input.trim();
        int i = s.indexOf("://");
        if (i >= 0) s = s.substring(i + 3);
        int j = s.indexOf('/');
        if (j >= 0) s = s.substring(0, j);
        int k = s.indexOf(':');
        if (k >= 0) s = s.substring(0, k);
        return s;
    }

    private static void check(Context ctx, String input, Cb sink) throws Exception {
        // 输出先过一遍 tee：既回调给界面，也攒成一份完整报告，最后统一落盘
        final StringBuilder rep = new StringBuilder();
        final Cb cb = new Cb() {
            public void line(String s) { rep.append(s).append('\n'); sink.line(s); }
            public void done() { sink.done(); }
        };

        String host = domainOf(input);
        if (host.length() == 0 || host.indexOf('.') < 0) { cb.line("域名格式不对"); return; }
        String d = ReconExtra.registrable(host);
        if (!d.equals(host)) cb.line("提示：按主域名 " + d + " 处理（子域不带备案/证书信息）");
        final String[] html = {""};
        boolean isUrl = input.trim().startsWith("http");
        String scheme = input.trim().startsWith("http://") ? "http" : "https";
        // 探测一律打在源站根上；不能把路径拼到原 URL 的查询串后面（那会得到同一个页面）
        String base = isUrl ? (scheme + "://" + host) : ("https://" + host);

        Fetcher.Resp page = null;
        try {
            cb.line("== 抓首页");
            page = Fetcher.get(base, 20000, null);
            if (page.code <= 0 && !"http".equals(scheme)) {
                page = Fetcher.get("http://" + host, 15000, null);   // https 打不通，退到明文再试一次
                if (page.code > 0) base = "http://" + host;          // 后面各分项也跟着走明文，别继续撞 https
            }
            if (page.code <= 0) {
                cb.line("  失败：" + page.err + "（后面的分项照跑）");
            } else {
                html[0] = page.body;
                cb.line("  " + page.code + "，" + page.body.length() + " 字节，" + page.ms + " 毫秒");
                HtmlSplit.Part part = HtmlSplit.split(page.body);
                for (String l : part.report.split("\n")) cb.line("  " + l);

                cb.line("== 页面里的哈希");
                Set<String> hs = new LinkedHashSet<String>();
                java.util.regex.Matcher m = java.util.regex.Pattern
                        .compile("[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}").matcher(page.body);
                while (m.find() && hs.size() < 20) {
                    int a = Math.max(0, m.start() - 80);
                    String c = page.body.substring(a, Math.min(page.body.length(), m.end() + 40)).toLowerCase();
                    if (c.contains("cloudflare") || c.contains("beacon") || c.contains("polyfill")
                            || c.contains("integrity=")) continue;
                    String tail = page.body.substring(m.end(), Math.min(page.body.length(), m.end() + 6)).toLowerCase();
                    if (tail.startsWith(".js") || tail.startsWith(".css") || tail.startsWith(".png")
                            || tail.startsWith(".jpg") || tail.startsWith(".woff")) continue;
                    if (a > 0 && page.body.charAt(a + 79) == '/') continue;
                    hs.add(m.group().toLowerCase());
                }
                if (hs.isEmpty()) cb.line("  没找到像密码哈希的串");
                else {
                    int idx = 0, hit = 0;
                    for (String h : hs) {
                        idx++;
                        String got = CrackActivity.quickCrack(h);
                        if (got != null) hit++;
                        cb.line("  " + idx + ". " + h.substring(0, 12) + "… "
                                + (got != null ? "撞开 → " + got : "未命中"));
                    }
                    cb.line("  小结：" + hs.size() + " 条里撞开 " + hit + " 条");
                }

                cb.line("== 注入探测（前 3 个参数）");
                List<ParamParser.Param> ps = ParamParser.parse(input, page.body);
                int n = 0;
                for (int i = 0; i < ps.size() && n < 3; i++) {
                    String pn = ps.get(i).name;
                    if (pn == null || pn.length() == 0) continue;
                    n++;
                    Probe.Result r2 = Probe.test(input, pn, null, 12000);
                    boolean hit = r2.errHit || r2.boolHit || r2.timeHit;
                    cb.line("  [" + pn + "] " + (hit ? "命中 " + (r2.errHit ? "报错 " : "")
                            + (r2.boolHit ? "布尔 " : "") + (r2.timeHit ? "时间" : "") : "未命中"));
                }
                if (ps.isEmpty()) cb.line("  页面没有可测参数");
            }

        if (page != null && page.code > 0) {
            cb.line("== 页面静态分析");
            for (String l : WebStatic.checks(page, base)) cb.line(l);
        }

        cb.line("== 敏感路径（12 个，只发一次 GET）");
        String home = page != null && page.code > 0 ? page.body : null;
        String[] paths = {"/.git/config", "/.env", "/backup.zip", "/server-status",
                "/phpinfo.php", "/robots.txt", "/sitemap.xml", "/wp-config.php.bak",
                "/.svn/entries", "/web.config.bak", "/config.php.bak", "/admin/"};
        int fake = 0, real = 0, denied = 0;
        for (int i = 0; i < paths.length; i++) {
            Fetcher.Resp r = Fetcher.get(base + paths[i], 8000, null);
            if (r.code != 200 && r.code != 401 && r.code != 403) continue;
            boolean same = home != null && r.code == 200
                    && (r.body.equals(home)
                    || (home.length() > 200 && Math.abs(r.body.length() - home.length()) < home.length() / 20));
            if (same) {
                fake++;
                cb.line("  " + r.code + "  " + paths[i] + "   假 200（内容和首页一样，SPA 兜底）");
            } else if (r.code != 200) {
                // 401/403 只说明"被拒"，可能是 WAF 统一页，不能算命中
                denied++;
                cb.line("  " + r.code + "  " + paths[i] + "  " + r.body.length() + " 字节   ← 被拒，可能只是网关，不算命中");
            } else {
                real++;
                cb.line("  " + r.code + "  " + paths[i] + "  " + r.body.length() + " 字节   ← 可能真能读到，人工看一眼");
            }
        }
        cb.line("  小结：可能读到 " + real + " 个，被拒 " + denied + " 个，SPA 兜底 " + fake + " 个");

        cb.line("== CORS");
        cb.line("  " + ReconExtra.cors(base));
        cb.line("== 允许的方法");
        cb.line("  " + ReconExtra.allow(base));
        cb.line("== 服务器证书");
        cb.line("  " + ReconExtra.tls(d));

        cb.line("== 当前解析");
        boolean allCf = true;
        try {
            InetAddress[] as = InetAddress.getAllByName(d);
            for (int i = 0; i < as.length; i++) {
                String ip = as[i].getHostAddress();
                boolean cf = ReconExtra.isCf(ip);
                if (!cf) allCf = false;
                cb.line("  " + ip + (cf ? "   [Cloudflare]" : "   [非 CF]"));
            }
            if (allCf) cb.line("  全是 CF 段：源站没暴露");
        } catch (Exception e) { cb.line("  解析失败"); }

        cb.line("== 泛解析检测");
        boolean wildcard = false;
        try {
            InetAddress probe = InetAddress.getByName("zz" + (System.currentTimeMillis() % 100000) + "." + d);
            wildcard = true;
            cb.line("  有泛解析（" + probe.getHostAddress() + "），子域结果不可信");
        } catch (Exception e) {
            cb.line("  没有泛解析");
        }

        cb.line("== 被动子域（证书日志 + 被动解析）");
        final java.util.List<String> plog = java.util.Collections.synchronizedList(new java.util.ArrayList<String>());
        Set<String> subs = ReconExtra.passive(d, plog);
        for (String l : plog) cb.line(l);
        if (subs.isEmpty()) {
            cb.line("  被动源全空，改用小字典兜底（16 个）");
            String[] dc = ReconExtra.dict();
            for (int i = 0; i < dc.length; i++) subs.add(dc[i] + "." + d);
        }
        final java.util.List<String> alived = java.util.Collections.synchronizedList(new java.util.ArrayList<String>());
        final java.util.List<String> list = new java.util.ArrayList<String>(subs);
        final int cap = Math.min(list.size(), 40);
        final java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(cap);
        java.util.concurrent.ExecutorService ex = java.util.concurrent.Executors.newFixedThreadPool(8);
        for (int i = 0; i < cap; i++) {
            final String subHost = list.get(i);
            ex.execute(new Runnable() {
                public void run() {
                    try {
                        String ip = InetAddress.getByName(subHost).getHostAddress();
                        alived.add(subHost + " → " + ip + (ReconExtra.isCf(ip) ? "  [CF]" : "  [非 CF]"));
                    } catch (Exception ignored) {
                    } finally {
                        latch.countDown();
                    }
                }
            });
        }
        try { latch.await(); } catch (Exception ignored) { }
        ex.shutdown();
        cb.line("  候选 " + list.size() + " 个，解析成功 " + alived.size() + " 个");
        for (String a : alived) cb.line("  " + a);

        cb.line("== favicon 指纹");
        try {
            Fetcher.Resp fv = Fetcher.get(base + "/favicon.ico", 12000, null);
            if (fv.code > 0 && fv.body.length() > 0) {
                byte[] raw = fv.body.getBytes("ISO-8859-1");
                if (!ReconExtra.looksIcon(raw)) {
                    cb.line("  返回的不是图标（" + raw.length + " 字节，可能是 SPA 兜底页面），指纹不可用");
                } else {
                    String b64 = android.util.Base64.encodeToString(raw, android.util.Base64.NO_WRAP);
                    cb.line("  " + raw.length + " 字节，mmh3 = " + ReconExtra.faviconHash(b64.getBytes("UTF-8")));
                }
            } else cb.line("  没有 favicon");
        } catch (Exception e) { cb.line("  favicon 出错：" + e.getMessage()); }

        cb.line("== Whois");
        for (String l : ReconExtra.whois(d).split("\n")) cb.line(l);
        cb.line("== CNAME 线索");
        for (String l : ReconExtra.cname(d).split("\n")) cb.line(l);

        cb.line("== 备案");
        cb.line("  官方查询要验证码：回主界面点「查备案」");
        } finally {
            // 不管中间出没出错，只要跑过就留一份报告，并明说存到哪/为什么没存
            save(ctx, d, html[0], rep.toString(), cb);
        }
    }

    private static void save(Context ctx, String domain, String html, String report, Cb cb) {
        try {
            File out = new File(ctx.getExternalFilesDir(null), "SecBox/" + domain);
            if (!out.exists() && !out.mkdirs()) {
                cb.line("  报告没写进去：目录建不了（" + out.getAbsolutePath() + "）");
                return;
            }
            if (html != null && html.length() > 0) write(new File(out, "index.html"), html);
            write(new File(out, "站点报告.md"), report);
            cb.line("  报告已存：" + out.getAbsolutePath());
        } catch (Exception e) {
            cb.line("  报告没写进去：" + e.getClass().getSimpleName() + " " + e.getMessage());
        }
    }

    private static void write(File f, String s) throws Exception {
        FileOutputStream fos = new FileOutputStream(f);
        fos.write(s.getBytes("UTF-8"));
        fos.close();
    }
}