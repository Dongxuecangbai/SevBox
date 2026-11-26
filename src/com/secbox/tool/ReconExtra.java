package com.secbox.tool;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;

import javax.net.ssl.HttpsURLConnection;

/** 站点体检的追加项：CORS / 证书 / Whois / CNAME 接管 / 允许的方法。全只读。 */
public final class ReconExtra {

    private ReconExtra() { }

    /** 发一个带 Origin 的请求，看 ACAO 是否把它原样反射回来。 */
    public static String cors(String url) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(10000);
            c.setRequestProperty("Origin", "https://evil.example");
            c.setRequestProperty("User-Agent", "SecBox/7 (authorized)");
            int code = c.getResponseCode();
            String acao = c.getHeaderField("Access-Control-Allow-Origin");
            String acac = c.getHeaderField("Access-Control-Allow-Credentials");
            if (acao == null) return "状态 " + code + "，没有 CORS 头（正常）";
            boolean reflect = acao.contains("evil.example") || acao.equals("*");
            return "状态 " + code + "，ACAO=" + acao + (acac != null ? "，凭据=" + acac : "")
                    + (reflect ? "  ← 任意站都能读它的响应" : "  （有白名单，安全）");
        } catch (Exception e) {
            return "检测失败：" + e.getMessage();
        } finally {
            if (c != null) c.disconnect();
        }
    }

    /** 取服务器证书：主体、签发者、到期时间。 */
    public static String tls(String host) {
        HttpsURLConnection c = null;
        try {
            c = (HttpsURLConnection) new URL("https://" + host).openConnection();
            c.setConnectTimeout(12000);
            c.setReadTimeout(12000);
            c.connect();
            java.security.cert.Certificate[] certs = c.getServerCertificates();
            if (certs == null || certs.length == 0) return "没取到证书";
            X509Certificate x = (X509Certificate) certs[0];
            SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd");
            long days = (x.getNotAfter().getTime() - System.currentTimeMillis()) / 86400000L;
            return "主体 " + x.getSubjectDN().getName()
                    + "\n  签发 " + x.getIssuerDN().getName()
                    + "\n  到期 " + f.format(x.getNotAfter()) + "（还剩 " + days + " 天）";
        } catch (Exception e) {
            return "取证书失败：" + e.getMessage();
        } finally {
            if (c != null) c.disconnect();
        }
    }

    /** whois：拿主体、注册商、到期。 */
    public static String whois(String domain) {
        Fetcher.Resp r = Fetcher.get("https://api.hackertarget.com/whois/?q=" + domain, 15000, null);
        if (r.code <= 0) return "查询失败：" + r.err;
        StringBuilder sb = new StringBuilder();
        String[] lines = r.body.split("\n");
        String[] want = {"Registrar", "Creation Date", "Registry Expiry", "Expiration",
                "Name Server", "Registrant Organization", "Registrant Country"};
        for (int i = 0; i < lines.length && sb.length() < 600; i++) {
            for (int k = 0; k < want.length; k++) {
                if (lines[i].toLowerCase().startsWith(want[k].toLowerCase())) {
                    sb.append("  ").append(lines[i].trim()).append("\n");
                    break;
                }
            }
        }
        if (sb.length() == 0) {
            return "  whois 没有可用字段（hackertarget 免费额度很小，多半是限速；过一会儿再试）";
        }
        if (r.code != 200) return "  whois 请求没成功（" + r.code + "），过一会儿再试";
        return sb.toString();
    }

    /** 取可注册域（wejianzhan.com），子域一律去掉；备案/证书/whois 都要用它。 */
    public static String registrable(String host) {
        if (host == null) return "";
        String h = host.toLowerCase();
        String[] p = h.split("\\.");
        if (p.length <= 2) return h;
        String last2 = p[p.length - 2] + "." + p[p.length - 1];
        String[] multi = {"com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.hk",
                "com.tw", "co.uk", "co.jp", "com.sg", "com.au"};
        for (int i = 0; i < multi.length; i++) {
            if (last2.equals(multi[i])) {
                return p[p.length - 3] + "." + last2;
            }
        }
        return last2;
    }

    /** 判断响应体是不是真的那个文件（ICO/PNG/GIF 魔数）。 */
    public static boolean looksIcon(byte[] b) {
        if (b == null || b.length < 8) return false;
        if ((b[0] & 0xff) == 0 && (b[1] & 0xff) == 0 && (b[2] & 0xff) == 1 && (b[3] & 0xff) == 0) return true;
        if ((b[0] & 0xff) == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G') return true;
        if (b[0] == 'G' && b[1] == 'I' && b[2] == 'F') return true;
        if (b[0] == 'B' && b[1] == 'M') return true;
        return false;
    }

    /** 被动 DNS：从证书日志与被动解析服务里拿真实存在的子域。 */
    public static java.util.Set<String> passive(String domain, java.util.List<String> log) {
        java.util.Set<String> out = new java.util.LinkedHashSet<String>();
        String[] urls = {
                "https://api.certspotter.com/v1/issuances?domain=" + domain
                        + "&include_subdomains=true&expand=dns_names",
                "https://api.hackertarget.com/hostsearch/?q=" + domain,
                "https://rapiddns.io/subdomain/" + domain + "?full=1",
                "https://crt.sh/?q=%25." + domain + "&output=json"
        };
        String[] names = {"certspotter", "hackertarget", "rapiddns", "crt.sh"};
        java.util.regex.Pattern pat = java.util.regex.Pattern
                .compile("([a-zA-Z0-9_*][a-zA-Z0-9_*.\\-]{0,60}\\." + domain.replace(".", "\\.") + ")");
        for (int i = 0; i < urls.length; i++) {
            int before = out.size();
            Fetcher.Resp r = Fetcher.get(urls[i], 15000, null);
            if (r.code <= 0) { log.add("  " + names[i] + " 失败：" + r.err); continue; }
            java.util.regex.Matcher m = pat.matcher(r.body);
            while (m.find() && out.size() < 300) {
                String h = m.group(1).toLowerCase().replace("*.", "");
                if (h.endsWith(domain) && !h.equals(domain)) out.add(h);
            }
            log.add("  " + names[i] + "：+" + (out.size() - before) + "（累计 " + out.size() + "）");
        }
        return out;
    }

    /** 常见字典兜底：只为在被动源全空时还能试一下。 */
    public static String[] dict() {
        return new String[]{"www", "m", "api", "admin", "mail", "smtp", "cdn", "static",
                "img", "app", "test", "dev", "vpn", "pay", "shop", "blog"};
    }

    /** Shodan 同款 favicon 指纹。 */
    public static int faviconHash(byte[] data) {
        int h1 = 0x9747b28c, c1 = 0xcc9e2d51, c2 = 0x1b873593, len = data.length, i = 0;
        while (len - i >= 4) {
            int k1 = (data[i] & 0xff) | ((data[i + 1] & 0xff) << 8)
                    | ((data[i + 2] & 0xff) << 16) | ((data[i + 3] & 0xff) << 24);
            k1 *= c1; k1 = Integer.rotateLeft(k1, 15); k1 *= c2;
            h1 ^= k1; h1 = Integer.rotateLeft(h1, 13); h1 = h1 * 5 + 0xe6546b64;
            i += 4;
        }
        int k1 = 0;
        switch (len & 3) {
            case 3: k1 ^= (data[i + 2] & 0xff) << 16;
            case 2: k1 ^= (data[i + 1] & 0xff) << 8;
            case 1: k1 ^= (data[i] & 0xff); k1 *= c1;
                k1 = Integer.rotateLeft(k1, 15); k1 *= c2; h1 ^= k1;
        }
        h1 ^= len; h1 ^= (h1 >>> 16); h1 *= 0x85ebca6b;
        h1 ^= (h1 >>> 13); h1 *= 0xc2b2ae35; h1 ^= (h1 >>> 16);
        return h1;
    }
    /** 粗判 Cloudflare 段。 */
    public static boolean isCf(String ip) {
        String[] p = {"104.", "172.64.", "172.65.", "172.66.", "172.67.", "172.68.",
                "172.69.", "172.70.", "172.71.", "188.114.", "162.158.", "162.159.",
                "173.245.", "103.21.", "103.22.", "103.31.", "141.101.", "108.162.",
                "190.93.", "197.234.", "198.41."};
        for (int i = 0; i < p.length; i++) if (ip.startsWith(p[i])) return true;
        return false;
    }

    private static final String[] DEAD = {
        "herokuapp.com", "github.io", "s3.amazonaws.com", "azurewebsites.net",
        "cloudfront.net", "netlify.app", "vercel.app", "trafficmanager.net",
        "wordpress.com", "ghost.io", "readthedocs.io", "statuspage.io"
    };

    /** 查 CNAME，看有没有指向已停用服务的悬挂记录。 */
    public static String cname(String domain) {
        Fetcher.Resp r = Fetcher.get("https://api.hackertarget.com/dnslookup/?q=" + domain, 15000, null);
        if (r.code <= 0) return "查询失败：" + r.err;
        StringBuilder sb = new StringBuilder();
        String[] lines = r.body.split("\n");
        int n = 0;
        for (int i = 0; i < lines.length && n < 15; i++) {
            String l = lines[i].trim();
            if (!l.toLowerCase().contains("cname")) continue;
            n++;
            boolean dead = false;
            String low = l.toLowerCase();
            for (int k = 0; k < DEAD.length; k++) if (low.contains(DEAD[k])) dead = true;
            sb.append("  ").append(l).append(dead ? "   ← 指向第三方平台，查它是否还占用" : "").append("\n");
        }
        return sb.length() == 0 ? "  没有 CNAME 记录" : sb.toString();
    }

    /** 看服务器允许哪些方法。 */
    public static String allow(String url) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(url).openConnection();
            c.setRequestMethod("OPTIONS");
            c.setConnectTimeout(10000);
            c.setReadTimeout(10000);
            c.setRequestProperty("User-Agent", "SecBox/7 (authorized)");
            int code = c.getResponseCode();
            String allow = c.getHeaderField("Allow");
            return "状态 " + code + "，Allow：" + (allow == null ? "未声明" : allow)
                    + (allow != null && (allow.contains("PUT") || allow.contains("DELETE"))
                    ? "  ← 开放了写方法，注意" : "");
        } catch (Exception e) {
            return "检测失败：" + e.getMessage();
        } finally {
            if (c != null) c.disconnect();
        }
    }
}