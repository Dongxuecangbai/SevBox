package com.secbox.tool;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** 把一份 HTML 拆开：结构统计、内联脚本/样式、表单、注释、外链。 */
public final class HtmlSplit {

    public static class Part {
        public String report = "";
        public List<String> scripts = new ArrayList<String>();
        public List<String> styles = new ArrayList<String>();
    }

    private static final Pattern SCRIPT = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>([\\s\\S]*?)</script>", Pattern.CASE_INSENSITIVE);
    private static final Pattern STYLE = Pattern.compile("<style[^>]*>([\\s\\S]*?)</style>", Pattern.CASE_INSENSITIVE);
    private static final Pattern FORM = Pattern.compile("<form[^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern ACTION = Pattern.compile("action\\s*=\\s*[\"']([^\"']*)", Pattern.CASE_INSENSITIVE);
    private static final Pattern METHOD = Pattern.compile("method\\s*=\\s*[\"']?([a-zA-Z]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern INPUT = Pattern.compile("<input[^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern NAME = Pattern.compile("name\\s*=\\s*[\"']([^\"']+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern COMMENT = Pattern.compile("<!--([\\s\\S]*?)-->", Pattern.CASE_INSENSITIVE);
    private static final Pattern TAG = Pattern.compile("<([a-zA-Z][a-zA-Z0-9]*)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern REDIR_JS = Pattern.compile("(?:location\\.href|location\\.replace)\\s*=\\s*[\"']([^\"']{4,200})", Pattern.CASE_INSENSITIVE);
    private static final Pattern REDIR_META = Pattern.compile("http-equiv\\s*=\\s*[\"']refresh[\"'][^>]*url=([^\"'>]{4,200})", Pattern.CASE_INSENSITIVE);
    private static final Pattern IFRAME = Pattern.compile("<iframe[^>]*src\\s*=\\s*[\"']([^\"']{4,200})", Pattern.CASE_INSENSITIVE);
    private static final Pattern API = Pattern.compile("[\"'](/?api/[A-Za-z0-9_/.-]{2,80}|/v[0-9]+/[A-Za-z0-9_/.-]{2,80})[\"']");
    private static final Pattern KEY = Pattern.compile("(AKID[A-Za-z0-9]{13,}|sk-[A-Za-z0-9]{20,}|[\"']?(?:access_?key|secret_?key|app_?key|appsecret|api_?key)[\"']?\\s*[:=]\\s*[\"'][A-Za-z0-9_\\-]{12,}[\"'])", Pattern.CASE_INSENSITIVE);
    private static final Pattern FW = Pattern.compile("(vue|react|angular|jquery|thinkphp|spring|laravel|django|flask|nuxt|next\\.js|element-ui|layui|bootstrap|wordpress)", Pattern.CASE_INSENSITIVE);
    private static final Pattern VER = Pattern.compile("([a-z-]{3,12})[\\.@/-]v?([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)", Pattern.CASE_INSENSITIVE);
    private static final Pattern VIPWORD = Pattern.compile("(会员|VIP|vip专属|付费|开通|订阅|购买后|premium|subscribe)", Pattern.CASE_INSENSITIVE);
    private static final Pattern DEBUGWORD = Pattern.compile("(debug\\s*[:=]\\s*true|is_?dev|test_?account|测试账号|内部测试|TODO|FIXME|console\\.log)", Pattern.CASE_INSENSITIVE);

    /** 报告里是否给密钥打码，默认开。 */
    public static boolean maskOn = true;

    /** 密钥只露前 8 后 4，别把整串写进报告。 */
    private static String mask(String s) {
        if (s == null) return "";
        if (!maskOn) return s;
        if (s.length() <= 14) return s;
        return s.substring(0, 8) + "…" + s.substring(s.length() - 4);
    }

    public static Part split(String html) {
        Part p = new Part();
        StringBuilder sb = new StringBuilder();
        sb.append("# 拆解报告\n\n");
        sb.append("原始长度 ").append(html.length()).append(" 字符\n\n");

        Matcher ts = TAG.matcher(html);
        java.util.Map<String, Integer> tags = new java.util.TreeMap<String, Integer>();
        while (ts.find()) {
            String t = ts.group(1).toLowerCase();
            Integer c = tags.get(t);
            tags.put(t, c == null ? 1 : c + 1);
        }
        sb.append("## 结构\n");
        for (java.util.Map.Entry<String, Integer> e : tags.entrySet())
            sb.append("  <").append(e.getKey()).append(">  ").append(e.getValue()).append("\n");

        Matcher ms = SCRIPT.matcher(html);
        int si = 0;
        sb.append("\n## 内联脚本\n");
        while (ms.find()) {
            String body = ms.group(1).trim();
            if (body.length() < 20) continue;
            si++;
            p.scripts.add(body);
            sb.append("  第 ").append(si).append(" 段 ").append(body.length()).append(" 字符\n");
        }
        if (si == 0) sb.append("  没有内联脚本\n");

        Matcher mst = STYLE.matcher(html);
        int sti = 0;
        sb.append("\n## 内联样式\n");
        while (mst.find()) {
            String body = mst.group(1).trim();
            if (body.length() < 20) continue;
            sti++;
            p.styles.add(body);
            sb.append("  第 ").append(sti).append(" 段 ").append(body.length()).append(" 字符\n");
        }
        if (sti == 0) sb.append("  没有内联样式\n");

        sb.append("\n## 表单\n");
        Matcher mf = FORM.matcher(html);
        int fi = 0;
        while (mf.find() && fi < 20) {
            fi++;
            String tag = mf.group();
            Matcher a = ACTION.matcher(tag);
            Matcher m = METHOD.matcher(tag);
            sb.append("  表单 ").append(fi).append("：action=").append(a.find() ? a.group(1) : "(无)")
                    .append("  method=").append(m.find() ? m.group(1).toUpperCase() : "GET").append("\n");
        }
        if (fi == 0) sb.append("  页面里没有 <form>\n");

        sb.append("\n## 输入项\n");
        Matcher mi = INPUT.matcher(html);
        Set<String> names = new LinkedHashSet<String>();
        while (mi.find() && names.size() < 40) {
            Matcher n = NAME.matcher(mi.group());
            if (n.find()) names.add(n.group(1));
        }
        if (names.isEmpty()) sb.append("  没有命名输入项\n");
        else for (String n : names) sb.append("  ").append(n).append("\n");

        sb.append("\n## 注释\n");
        Matcher mc = COMMENT.matcher(html);
        int ci = 0;
        while (mc.find() && ci < 10) {
            String body = mc.group(1).trim();
            if (body.length() < 4) continue;
            ci++;
            sb.append("  ").append(body.length() > 70 ? body.substring(0, 70) + "…" : body).append("\n");
        }
        if (ci == 0) sb.append("  没有注释\n");

        sb.append("\n## 接口路径\n");
        Set<String> apis = new LinkedHashSet<String>();
        Matcher ma = API.matcher(html);
        while (ma.find() && apis.size() < 40) apis.add(ma.group(1));
        if (apis.isEmpty()) sb.append("  没提取到接口路径（可能服务端渲染）\n");
        else for (String a : apis) sb.append("  ").append(a).append("\n");

        sb.append("\n## 疑似密钥 / 凭据\n");
        int kc = 0;
        Matcher mk = KEY.matcher(html);
        while (mk.find() && kc < 10) { kc++; sb.append("  ").append(mask(mk.group(1))).append("\n"); }
        if (kc == 0) sb.append("  没看到明显的 AK/SK/token\n");

        sb.append("\n## 框架与版本\n");
        Set<String> fw = new LinkedHashSet<String>();
        Matcher mf2 = FW.matcher(html);
        while (mf2.find() && fw.size() < 12) fw.add(mf2.group(1).toLowerCase());
        Matcher mv2 = VER.matcher(html);
        Set<String> vers = new LinkedHashSet<String>();
        while (mv2.find() && vers.size() < 10) {
            String v = mv2.group(1) + " " + mv2.group(2);
            if (v.length() < 26) vers.add(v);
        }
        if (fw.isEmpty() && vers.isEmpty()) sb.append("  没识别出框架\n");
        else {
            sb.append("  框架：").append(fw.isEmpty() ? "未知" : fw.toString()).append("\n");
            for (String v : vers) sb.append("  版本线索：").append(v).append("\n");
        }

        sb.append("\n## 调试 / 测试痕迹\n");
        int dc = 0;
        Matcher md = DEBUGWORD.matcher(html);
        while (md.find() && dc < 12) { dc++; sb.append("  ").append(md.group(1)).append("\n"); }
        if (dc == 0) sb.append("  没看到调试开关或测试账号\n");

        sb.append("\n## 付费墙真实性\n");
        Matcher mvip = VIPWORD.matcher(html);
        boolean hasVipWord = mvip.find();
        boolean hasHide = html.toLowerCase().contains("display:none") || html.toLowerCase().contains("visibility:hidden");
        boolean hasVipField = html.contains("isVip") || html.contains("vipLevel") || html.contains("pay_status");
        if (hasVipWord && (hasHide || hasVipField)) {
            sb.append("  ⚠ 页面里同时出现会员字样和隐藏/状态字段：内容很可能已经下发，只是被前端藏了\n");
        } else if (hasVipWord) {
            sb.append("  有会员入口，但没看到内容已下发的迹象（可能走接口拉数据）\n");
        } else {
            sb.append("  这个页面没有会员相关内容\n");
        }

        sb.append("\n## 跳转链（壳站/落地页看这里）\n");
        int ri = 0;
        Matcher rj = REDIR_JS.matcher(html);
        while (rj.find() && ri < 8) { ri++; sb.append("  JS 跳转 → ").append(rj.group(1)).append("\n"); }
        Matcher rm = REDIR_META.matcher(html);
        while (rm.find() && ri < 12) { ri++; sb.append("  meta 刷新 → ").append(rm.group(1)).append("\n"); }
        Matcher rf = IFRAME.matcher(html);
        while (rf.find() && ri < 16) { ri++; sb.append("  iframe → ").append(rf.group(1)).append("\n"); }
        if (ri == 0) sb.append("  没有跳转，就是个普通页面\n");

        p.report = sb.toString();
        return p;
    }
}