package com.secbox.tool;

import android.util.Base64;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * 统一取数入口：直连，或经中继（出口在服务器）。
 * 中继协议：POST {relay}/fetch  {"url": "...", "method": "GET"}  →  {status, body_b64, ms}
 */
public final class Fetcher {

    private static final String BROWSER_UA =
            "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) "
                    + "Chrome/120.0 Mobile Safari/537.36";

    /** 中继鉴权走 Cfg.RELAY_KEY，别把 key 散在代码里。 */
    private static final String KEY = Cfg.RELAY_KEY;
    private static final String UA = Cfg.UA;

    /** 全局上下文，用来读代理配置。 */
    public static android.content.Context ctx;

    public static class Resp {
        public int code;
        public String body = "";
        public long ms;
        public String err = "";
        public boolean viaRelay;
        public java.util.Map<String, String> headers = new java.util.LinkedHashMap<String, String>();
    }

    private Fetcher() {
    }

    public static Resp get(String target, int timeoutMs, String relay) {
        String raw = clean(target);
        boolean hasScheme = raw.startsWith("http://") || raw.startsWith("https://");
        String url = hasScheme ? raw : "https://" + raw;
        Resp r = (relay == null || relay.length() == 0) ? direct(url, timeoutMs) : throughRelay(relay, url, timeoutMs);
        if (r.code < 0 && !hasScheme && raw.length() > 0) {
            String plain = "http://" + raw;
            Resp r2 = (relay == null || relay.length() == 0) ? direct(plain, timeoutMs) : throughRelay(relay, plain, timeoutMs);
            if (r2.code > 0) return r2;
        }
        return r;
    }

    /** 清洗粘贴来的地址：去空白、去包裹的引号书名号、全角转半角、补协议。 */
    static String clean(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
            switch (c) {
                case '／': sb.append('/'); break;
                case '：': sb.append(':'); break;
                case '？': sb.append('?'); break;
                case '＝': sb.append('='); break;
                case '＆': sb.append('&'); break;
                case '．': sb.append('.'); break;
                case '＃': sb.append('#'); break;
                case '％': sb.append('%'); break;
                default: sb.append(c);
            }
        }
        String u = sb.toString();
        int start = 0;
        while (start < u.length() && "\"'“”‘’《》<>【】[]".indexOf(u.charAt(start)) >= 0) start++;
        int end = u.length();
        while (end > start && "\"'“”‘’《》<>【】[]".indexOf(u.charAt(end - 1)) >= 0) end--;
        u = u.substring(start, end);
        if (u.startsWith("//")) u = "https:" + u;
        if (u.startsWith("ttp://")) u = "h" + u;
        if (u.startsWith("https:/") && !u.startsWith("https://")) u = "https://" + u.substring(7);
        else if (u.startsWith("http:/") && !u.startsWith("http://")) u = "http://" + u.substring(6);
        return u;
    }

    /** 把异常翻译成能看懂的一句话。 */
    private static String humanize(Exception e) {
        if (e instanceof java.net.MalformedURLException) return "地址格式不对（要带 http:// 或 https://）";
        if (e instanceof java.net.UnknownHostException) return "域名解析失败（这个域名不存在或解析不到）";
        if (e instanceof java.net.SocketTimeoutException) return "超时（目标没响应，可能被墙或站点已挂）";
        if (e instanceof javax.net.ssl.SSLHandshakeException) return "证书握手失败（HTTPS 被拦或被中间人）";
        if (e instanceof javax.net.ssl.SSLException) return "TLS 加密握手失败";
        if (e instanceof java.net.ConnectException) return "连接被拒绝（端口不通）";
        if (e instanceof java.io.FileNotFoundException) return "页面不存在";
        return "网络错误（请求没走通）";
    }

    private static Resp direct(String target, int timeoutMs) {
        return direct(target, timeoutMs, false);
    }

    /** 自签/过期证书站点：握手失败时用“不校验证书”重试一次。 */
    private static Resp direct(String target, int timeoutMs, boolean insecure) {
        Resp r = new Resp();
        long t0 = System.currentTimeMillis();
        HttpURLConnection c = null;
        try {
            URL url = new URL(target);
            ProxyStore.Entry pe = null;
            if (ctx != null && ProxyStore.enabled(ctx)) pe = ProxyStore.pick(ctx);
            if (pe != null) {
                c = (HttpURLConnection) url.openConnection(ProxyStore.toProxy(pe));
                String ah = ProxyStore.authHeader(pe);
                if (ah != null) c.setRequestProperty("Proxy-Authorization", ah);
            } else if (insecure && url.getProtocol().equals("https")) {
                try {
                    javax.net.ssl.SSLContext sc = javax.net.ssl.SSLContext.getInstance("TLS");
                    sc.init(null, new javax.net.ssl.TrustManager[]{
                            new javax.net.ssl.X509TrustManager() {
                                public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) { }
                                public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) { }
                                public java.security.cert.X509Certificate[] getAcceptedIssuers() {
                                    return new java.security.cert.X509Certificate[0];
                                }
                            }}, new java.security.SecureRandom());
                    javax.net.ssl.HttpsURLConnection hc =
                            (javax.net.ssl.HttpsURLConnection) url.openConnection();
                    hc.setSSLSocketFactory(sc.getSocketFactory());
                    hc.setHostnameVerifier(new javax.net.ssl.HostnameVerifier() {
                        public boolean verify(String h, javax.net.ssl.SSLSession s) { return true; }
                    });
                    c = hc;
                } catch (Exception e2) {
                    c = (HttpURLConnection) url.openConnection();
                }
            } else {
                c = (HttpURLConnection) url.openConnection();
            }
            c.setRequestMethod("GET");
            c.setConnectTimeout(timeoutMs);
            c.setReadTimeout(timeoutMs);
            c.setInstanceFollowRedirects(true);
            c.setRequestProperty("User-Agent", BROWSER_UA);
            c.setRequestProperty("Accept", "text/html,application/json,*/*");
            c.setRequestProperty("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8");
            r.code = c.getResponseCode();
            java.util.Map<String, java.util.List<String>> hs = c.getHeaderFields();
            if (hs != null) {
                for (java.util.Map.Entry<String, java.util.List<String>> e : hs.entrySet()) {
                    if (e.getKey() == null || e.getValue() == null || e.getValue().isEmpty()) continue;
                    r.headers.put(e.getKey().toLowerCase(), e.getValue().get(0));
                }
            }
            InputStream in = (r.code >= 400) ? c.getErrorStream() : c.getInputStream();
            byte[] raw = readAllBytes(in);
            String ct = r.headers.get("content-type");
            r.body = decodeBody(raw, ct);
            if (r.body.contains("__cf_chl") || r.body.contains("Just a moment")
                    || r.body.contains("Checking your browser")) {
                r.err = "被 Cloudflare 人机验证拦住了";
            }
        } catch (Exception e) {
            if (!insecure && e instanceof javax.net.ssl.SSLHandshakeException) {
                return direct(target, timeoutMs, true);
            }
            // 代理挂了就退回直连，别让整份体检全废
            if (ctx != null && ProxyStore.enabled(ctx)
                    && (e instanceof java.net.ConnectException || e instanceof java.net.SocketTimeoutException)) {
                ProxyStore.setEnabled(ctx, false);
                Resp fallback = direct(target, timeoutMs, false);
                if (fallback.code > 0) {
                    fallback.err = "代理不通，已自动回退直连";
                    return fallback;
                }
            }
            r.code = -1;
            r.err = humanize(e);
        } finally {
            if (c != null) c.disconnect();
            r.ms = System.currentTimeMillis() - t0;
        }
        return r;
    }

    private static Resp throughRelay(String relay, String target, int timeoutMs) {
        Resp r = new Resp();
        r.viaRelay = true;
        long t0 = System.currentTimeMillis();
        HttpURLConnection c = null;
        try {
            String base = relay.trim();
            if (!base.startsWith("http://") && !base.startsWith("https://")) base = "https://" + base;
            while (base.endsWith("/")) base = base.substring(0, base.length() - 1);
            if (!base.endsWith("/fetch")) base = base + "/fetch";

            c = (HttpURLConnection) new URL(base).openConnection();
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setConnectTimeout(timeoutMs);
            c.setReadTimeout(timeoutMs + 8000);
            c.setRequestProperty("Content-Type", "application/json");
            if (KEY != null && KEY.length() > 0) c.setRequestProperty("X-SecBox-Key", KEY);

            JSONObject body = new JSONObject();
            body.put("url", target);
            body.put("method", "GET");
            byte[] payload = body.toString().getBytes("UTF-8");
            c.setFixedLengthStreamingMode(payload.length);
            OutputStream os = c.getOutputStream();
            os.write(payload);
            os.flush();
            os.close();

            int sc = c.getResponseCode();
            String raw = readAll(sc >= 400 ? c.getErrorStream() : c.getInputStream());
            if (sc != 200) {
                r.code = -1;
                String brief = "中继返回 " + sc;
                if (raw != null && raw.trim().startsWith("<")) brief += "（网关错误页：目标站多半挂了或超时）";
                r.err = brief;
                return r;
            }
            JSONObject o = new JSONObject(raw);
            if (o.has("error")) {
                r.code = -1;
                r.err = "中继拒绝：" + o.optString("error");
                return r;
            }
            r.code = o.optInt("status", -1);
            r.ms = o.optLong("ms", 0);
            String b64 = o.optString("body_b64", "");
            r.body = b64.length() == 0 ? "" : new String(Base64.decode(b64, Base64.DEFAULT), "UTF-8");
        } catch (Exception e) {
            r.code = -1;
            r.err = "中继失败：" + humanize(e) + "（可清空中继框改直连）";
        } finally {
            if (c != null) c.disconnect();
            if (r.ms == 0) r.ms = System.currentTimeMillis() - t0;
        }
        return r;
    }

    /** 按 Content-Type 或内容自动判断编码，GBK 站点也能正常显示。 */
    static String decodeBody(byte[] raw, String contentType) {
        String charset = null;
        if (contentType != null) {
            int i = contentType.toLowerCase().indexOf("charset=");
            if (i >= 0) {
                charset = contentType.substring(i + 8).trim();
                int semi = charset.indexOf(';');
                if (semi > 0) charset = charset.substring(0, semi);
                charset = charset.replace("\"", "").trim();
            }
        }
        if (charset != null) {
            try { return new String(raw, charset); } catch (Exception ignored) { }
        }
        try {
            java.nio.charset.CharsetDecoder d = java.nio.charset.StandardCharsets.UTF_8
                    .newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT);
            return d.decode(java.nio.ByteBuffer.wrap(raw)).toString();
        } catch (Exception e) {
            try { return new String(raw, "GBK"); } catch (Exception ignored) { }
            return new String(raw);
        }
    }

    static byte[] readAllBytes(InputStream in) throws Exception {
        if (in == null) return new byte[0];
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
        in.close();
        return bos.toByteArray();
    }

    private static String readAll(InputStream in) throws Exception {
        if (in == null) return "";
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
        in.close();
        return bos.toString("UTF-8");
    }
}
