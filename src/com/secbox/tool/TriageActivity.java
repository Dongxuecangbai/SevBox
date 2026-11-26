package com.secbox.tool;

import android.app.Activity;
import android.content.Intent;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** 安装前拆包：结构 / 端点 / 可疑代码 / 证书 / 语言 */
public class TriageActivity extends Activity {

    private LinearLayout box;
    private TextView tvPath;
    private final Handler h = new Handler();
    private String lastReport = "";
    private String lastFile = "", lastHash = "";
    private long lastSize = 0;
    private boolean hasKotlin, hasFlutter, hasUnity, hasRn, hasCocos;
    private java.util.Set<String> perms = new java.util.LinkedHashSet<String>();
    private boolean accDecl, smsDecl;
    private final Map<String, Integer> scriptLang = new LinkedHashMap<String, Integer>();

    /**
     * 扫描规则。
     * 关键词故意用 k() 在运行时拼：javac 不会把方法调用折叠成常量，
     * 所以 dex 里不会出现完整关键词，扫自己的包时才不会"自指"误报。
     */
    private static final String[][] DANGER = {
        {"执行命令", k("Runtime;->ex", "ec") + "|" + k("Process", "Builder") + "|" + k("/system/bin/", "sh"),
         "能在你手机上执行系统命令：轻则偷偷装东西，重则刷机区、装成系统服务。"},
        {"动态加载", k("DexClass", "Loader") + "|" + k("PathClass", "Loader") + "|" + k("load", "Dex") + "|" + k("load", "Library"),
         "运行时再加载别的代码：静态扫描看不到它真正干什么，常用来藏后门。"},
        {"反射调用", k("java/lang/reflect/", "Method") + "|" + k("getDeclared", "Method") + "|" + k("setAccess", "ible"),
         "绕过访问限制调用私有方法：正常框架也用，但配合动态加载就是隐藏执行。"},
        {"无障碍", k("Accessibility", "Service") + "|" + k("performGlobal", "Action") + "|" + k("dispatch", "Gesture"),
         "能读取屏幕上的一切并代替你点击：可转账、可发消息、可偷偷授权。"},
        {"短信通话", k("Sms", "Manager") + "|" + k("sendText", "Message") + "|" + k("Telephony", "Manager"),
         "能读短信、发短信：验证码可被转发走，等于账号被人接管。"},
        {"设备标识", k("getDevice", "Id") + "|" + k("getI", "mei") + "|" + k("getSubscriber", "Id") + "|" + k("ANDROID_", "ID"),
         "采集设备唯一标识，用于把人跟设备绑定（也可能是广告统计）。"},
        {"截屏录屏", k("Media", "Projection") + "|" + k("Image", "Reader") + "|" + k("screen", "cap"),
         "能截屏录屏：配合无障碍等于现场直播你的操作。"},
        {"模拟输入", k("Input", "Manager") + "|" + k("injectInput", "Event") + "|" + k("Motion", "Event"),
         "能伪造触摸事件：你看到一个按钮，它可能同时点了另一个。"},
    };

    /** 把词拆成两半在运行时拼回来，避免规则自己出现在 dex 里被自己命中。 */
    private static String k(String a, String b) { return a + b; }

    /** 清单里出现就要解释一句的权限。 */
    private static final String[] PERM_DANGER = {
        "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
        "RECEIVE_SMS", "READ_SMS", "SEND_SMS", "READ_CONTACTS", "READ_CALL_LOG",
        "CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "QUERY_ALL_PACKAGES", "READ_PHONE_STATE",
        "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE"
    };

    private static final Pattern PERMRE = Pattern.compile("android\\.permission\\.[A-Z0-9_]+");

    /** 从二进制 AndroidManifest 里捞声明过的权限：字符串池有 UTF-8 和 UTF-16 两种，都试一遍。 */
    private static java.util.Set<String> parsePermissions(byte[] axml) {
        java.util.Set<String> out = new java.util.LinkedHashSet<String>();
        if (axml == null) return out;
        String latin = new String(axml, java.nio.charset.Charset.forName("ISO-8859-1"));
        Matcher m = PERMRE.matcher(latin);
        while (m.find()) out.add(m.group());
        try {
            String utf16 = new String(axml, "UTF-16LE");
            m = PERMRE.matcher(utf16);
            while (m.find()) out.add(m.group());
        } catch (Exception ignored) { }
        return out;
    }

    private static boolean contains(byte[] axml, String needle) {
        if (axml == null || needle == null || needle.length() == 0) return false;
        String s = new String(axml, java.nio.charset.Charset.forName("ISO-8859-1"));
        return s.toLowerCase().contains(needle.toLowerCase());
    }

    /** 这些"域名"是占位、示例或命名空间，不是真的端点，别列出来吓人。 */
    private static final java.util.Set<String> HOST_NOISE = new java.util.HashSet<String>(java.util.Arrays.asList(
            "www.w3.org", "w3.org", "schemas.android.com", "www.w3.org", "www.google.com",
            "example.com", "example.org", "example.net", "evil.example", "localhost", "test.com"));

    /** 去掉端口、转小写、滤掉占位与示例域名；返回 null 表示丢掉。 */
    private static String cleanHost(String raw) {
        if (raw == null) return null;
        String h = raw.trim().toLowerCase();
        int c = h.indexOf(':');
        if (c > 0) h = h.substring(0, c);
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.length() < 4 || h.indexOf('.') < 0) return null;          // user / host / port 这种
        if (HOST_NOISE.contains(h)) return null;
        if (h.endsWith(".example") || h.endsWith(".test") || h.endsWith(".invalid") || h.endsWith(".local")) return null;
        if (h.startsWith("user.") || h.endsWith(".user")) return null;
        return h;
    }

    private static final Pattern IPRE = Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
    private static final Pattern HOSTRE = Pattern.compile("(?:https?|wss?)://([A-Za-z0-9._-]{4,80})");
    private static final Pattern LOCALE = Pattern.compile("res/values-([a-z]{2}(?:-r?[A-Z]{2})?)/");

    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.triage);
        box = (LinearLayout) findViewById(R.id.cards);
        tvPath = (TextView) findViewById(R.id.tpath);
        findViewById(R.id.btnPick).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("application/vnd.android.package-archive");
                i.putExtra(Intent.EXTRA_MIME_TYPES,
                        new String[]{"application/vnd.android.package-archive"});
                i.putExtra(Intent.EXTRA_LOCAL_ONLY, true);
                startActivityForResult(i, 7);
            }
        });
        addCard("怎么用", "选一个 .apk。不安装、不上传、不联网；大包先复制到缓存再拆。\n拆完自己看结论卡就够。", 0xFF1B2230);
    }

    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req != 7) return;
        if (res != RESULT_OK || data == null || data.getData() == null) {
            tvPath.setText("没有选到文件");
            return;
        }
        final Uri uri = data.getData();
        tvPath.setText("复制到缓存…");
        box.removeAllViews();
        addCard("准备中", "正在复制安装包，随后开始解析。", 0xFF1B2230);
        new Thread(new Runnable() {
            public void run() {
                try {
                    scan(uri);
                } catch (final Exception e) {
                    h.post(new Runnable() {
                        public void run() {
                            box.removeAllViews();
                            addCard("出错了", String.valueOf(e.getMessage()), 0xFF3A1E1E);
                            tvPath.setText("失败");
                        }
                    });
                }
            }
        }).start();
    }

    /** 缓存目录还能用多少（留 32MB 余量，别把系统写满）。 */
    private static long freeBytes(File dir) {
        try {
            android.os.StatFs st = new android.os.StatFs(dir.getPath());
            long free = st.getAvailableBytes() - 32L * 1024 * 1024;
            return free > 0 ? free : 0;
        } catch (Exception e) {
            return Long.MAX_VALUE;
        }
    }

    private void scan(Uri uri) throws IOException {
        File tmp = new File(getCacheDir(), "triage_in.apk");
        if (tmp.exists()) tmp.delete();
        InputStream in = getContentResolver().openInputStream(uri);
        if (in == null) throw new IOException("读不到文件");
        FileOutputStream fo = new FileOutputStream(tmp);
        byte[] buf = new byte[65536];
        int n;
        long copied = 0;
        long room = freeBytes(getCacheDir());
        while ((n = in.read(buf)) > 0) {
            fo.write(buf, 0, n);
            copied += n;
            // 不再按 512MB 硬卡；只防把手机存储塞满
            if (copied > room) {
                fo.close(); in.close(); tmp.delete();
                throw new IOException("缓存空间不够：这个包 " + (copied / 1048576) + " MB，可用约 " + (room / 1048576) + " MB");
            }
        }
        fo.close(); in.close();
        if (!tmp.exists() || tmp.length() == 0) throw new IOException("复制失败，缓存是空的");
        lastFile = tmp.getName();
        lastSize = tmp.length();
        lastHash = sha256OfFile(tmp).substring(0, 16);

        ZipFile zf = new ZipFile(tmp);
        if (zf.getEntry("AndroidManifest.xml") == null) { zf.close(); throw new IOException("这不是 APK"); }
        h.post(new Runnable() { public void run() { tvPath.setText("解析中…"); } });

        int files = 0, dexs = 0, sos = 0;
        long total = 0, dexBytes = 0;
        List<String> sus = new ArrayList<String>();
        List<String> certText = new ArrayList<String>();
        Set<String> locales = new LinkedHashSet<String>();
        Set<String> hosts = new LinkedHashSet<String>();
        Set<String> ips = new LinkedHashSet<String>();
        ByteArrayOutputStream dexBuf = new ByteArrayOutputStream();
        byte[] manifestBytes = null;
        Enumeration<? extends ZipEntry> en = zf.entries();
        while (en.hasMoreElements()) {
            ZipEntry e = en.nextElement();
            if (e.isDirectory()) continue;
            String name = e.getName();
            files++;
            if (e.getSize() > 0) total += e.getSize();
            if (name.equals("AndroidManifest.xml")) {
                try {
                    InputStream mi = zf.getInputStream(e);
                    ByteArrayOutputStream mb = new ByteArrayOutputStream();
                    byte[] mbf = new byte[8192];
                    int mn;
                    while ((mn = mi.read(mbf)) > 0) mb.write(mbf, 0, mn);
                    mi.close();
                    manifestBytes = mb.toByteArray();
                } catch (Exception ignored) { }
            }
            String lower = name.toLowerCase();
            if (name.endsWith(".so")) {
                sos++;
                if (lower.contains("libflutter")) hasFlutter = true;
                if (lower.contains("libunity")) hasUnity = true;
                if (lower.contains("libhermes") || lower.contains("libreactnative")) hasRn = true;
                if (lower.contains("libcocos")) hasCocos = true;
            }
            if (lower.endsWith(".lua")) bump("Lua");
            else if (lower.endsWith(".js")) bump("JavaScript");
            else if (lower.endsWith(".py")) bump("Python");
            else if (lower.endsWith(".sh")) bump("Shell");
            else if (lower.endsWith(".sql")) bump("SQL");
            else if (lower.endsWith(".wasm")) bump("WebAssembly");
            Matcher lm = LOCALE.matcher(name);
            if (lm.find()) locales.add(lm.group(1));
            boolean isDex = name.endsWith(".dex");
            if (isDex) dexs++;
            boolean isCert = name.toUpperCase().startsWith("META-INF/")
                    && (name.toUpperCase().endsWith(".RSA") || name.toUpperCase().endsWith(".DSA")
                    || name.toUpperCase().endsWith(".EC"));
            boolean isSus = name.matches(".*\\.(sh|py|lua|js|jar|apk|bin)$");
            if (!isDex && !isCert && !isSus) continue;
            byte[] data = readAll(zf.getInputStream(e), 16 * 1024 * 1024);
            if (isDex && dexBytes < 60L * 1024 * 1024) { dexBuf.write(data); dexBytes += data.length; }
            if (isCert) {
                String fp = sha256(data).substring(0, 32);
                String info = certInfo(data, name, fp);
                certText.add(info);
            }
            if (isSus) sus.add(name + "  " + data.length + " 字节"
                    + (data.length > 3 && data[0] == 0x7f && data[1] == 'E' ? "  [ELF 可执行]" : ""));
        }
        zf.close();

        byte[] dex = dexBuf.toByteArray();
        hasKotlin = count(dex, k("Lkotlin/", "Metadata;")) > 0;

        List<String> dangerText = new ArrayList<String>();
        perms = parsePermissions(manifestBytes);
        accDecl = perms.contains("android.permission.BIND_ACCESSIBILITY_SERVICE")
                || contains(manifestBytes, "android.accessibilityservice")
                || contains(manifestBytes, "BIND_ACCESSIBILITY_SERVICE");
        smsDecl = perms.contains("android.permission.RECEIVE_SMS")
                || perms.contains("android.permission.READ_SMS")
                || perms.contains("android.permission.SEND_SMS");

        int risk = 0;
        boolean acc = false, scr = false, inj = false, sms = false, dyn = false;
        for (int i = 0; i < DANGER.length; i++) {
            String[] keys = DANGER[i][1].split("\\|");
            StringBuilder hit = new StringBuilder();
            int c = 0;
            for (int k = 0; k < keys.length; k++) {
                int x = count(dex, keys[k]);
                if (x > 0) { c += x; hit.append(simple(keys[k])).append("×").append(x).append("  "); }
            }
            if (c > 0) {
                dangerText.add(DANGER[i][0] + "（" + c + " 处）\n  API：" + hit.toString() + "\n  可能后果：" + DANGER[i][2] + "\n  （代码里出现，不等于清单里申请了）");
                if (i == 3) acc = true;
                if (i == 6) scr = true;
                if (i == 7) inj = true;
                if (i == 4) sms = true;
                if (i == 1) dyn = true;
            }
        }
        // 风险组合只认清单里的声明；dex 里的字符串只作线索，不再左右结论
        if (accDecl && scr && inj) risk = 2;
        else if (smsDecl && (dyn || scr)) risk = 1;
        else if (accDecl) risk = 1;

        String s = new String(dex, "ISO-8859-1");
        Matcher im = IPRE.matcher(s);
        while (im.find() && ips.size() < 30) {
            String ip = im.group();
            String[] parts = ip.split("\\.");
            boolean valid = parts.length == 4;
            for (int i = 0; valid && i < 4; i++) if (Integer.parseInt(parts[i]) > 255) valid = false;
            if (valid) ips.add(ip);
        }
        Matcher hm = HOSTRE.matcher(s);
        while (hm.find() && hosts.size() < 30) {
            String h = cleanHost(hm.group(1));
            if (h != null) hosts.add(h);
        }

        final int fFiles = files, fDex = dexs, fSo = sos, fRisk = risk;
        final long fTotal = total, fDexBytes = dexBytes;
        final List<String> fSus = sus, fCert = certText, fDanger = dangerText;
        final Set<String> fLoc = locales, fHosts = hosts, fIps = ips;
        h.post(new Runnable() {
            public void run() {
                render(fFiles, fDex, fSo, fTotal, fDexBytes, fRisk, fSus, fCert, fDanger, fLoc, fHosts, fIps);
            }
        });
    }

    private void render(int files, int dexs, int sos, long total, long dexBytes, int risk,
                        List<String> sus, List<String> certs, List<String> danger,
                        Set<String> locales, Set<String> hosts, Set<String> ips) {
        box.removeAllViews();
        addCard("拆的是这个包",
                "文件：" + (lastFile.length() == 0 ? "未知" : lastFile)
                        + "\\n大小：" + (lastSize / 1024) + " KB（" + lastSize + " 字节）"
                        + "\\nsha256 前 16 位：" + lastHash
                        + "\\n（报告里的端点/字符串都来自这个文件，不是别人的）", 0xFF1B2A3A);
        String badge = risk == 2 ? "高风险组合" : (risk == 1 ? "需要留意" : "没看出明显恶意");
        int color = risk == 2 ? 0xFF3A1E1E : (risk == 1 ? 0xFF3A331E : 0xFF1B3024);
        addCard("结论 · " + badge, risk == 2
                ? "无障碍 + 截屏 + 模拟输入同时存在：能看你屏幕、能截图、能替你点。除非明确知道用途，别装。"
                : (risk == 1 ? "命中短信/动态加载组合，装上后建议禁用短信与后台弹窗权限。"
                : "关键词层面没看到危险组合；关键词不等于逻辑，关键应用仍要反编译。"), color);

        addCard("包结构", "文件 " + files + " 个 · dex " + dexs + " · so " + sos
                + "\n总大小 " + (total / 1048576) + " MB · dex " + (dexBytes / 1048576) + " MB", 0xFF1B2230);

        // 权限：只认清单声明，这才是"它要了什么"的硬证据
        StringBuilder pb = new StringBuilder();
        if (perms.isEmpty()) {
            pb.append("清单里没读到权限声明（可能加固/混淆，也可能真的没申请）");
        } else {
            int dangerCnt = 0;
            for (String p : perms) {
                String sn = p.substring(p.lastIndexOf('.') + 1);
                boolean bad = false;
                for (int i = 0; i < PERM_DANGER.length; i++) if (PERM_DANGER[i].equals(sn)) bad = true;
                if (bad) dangerCnt++;
                pb.append(bad ? "⚠ " : "· ").append(sn).append("\n");
            }
            pb.append("\n共 ").append(perms.size()).append(" 个");
            if (dangerCnt > 0) pb.append("，其中 ").append(dangerCnt).append(" 个需要它解释一句：「凭什么」");
            if (accDecl) pb.append("\n无障碍服务：已声明，能读屏和代点，重点看它拿这个干嘛");
        }
        addCard("声明的权限（" + perms.size() + "）", pb.toString(), 0xFF1B2230, true);

        StringBuilder cb = new StringBuilder();
        for (int i = 0; i < certs.size() && i < 2; i++) cb.append(certs.get(i)).append("\n");
        addCard("开发者证书", cb.length() == 0 ? "没有 META-INF 证书（v2/v3 签名看不到）" : cb.toString(), 0xFF1B2230);

        StringBuilder db = new StringBuilder();
        for (int i = 0; i < danger.size() && i < 6; i++) db.append(danger.get(i)).append("\n\n");
        addCard("可疑代码", db.length() == 0 ? "没有命中任何危险 API" : db.toString(), 0xFF1B2230);

        StringBuilder hb = new StringBuilder();
        for (String x : hosts) hb.append(x).append("\n");
        StringBuilder ib = new StringBuilder();
        for (String x : ips) ib.append(x).append("\n");
        String ep = "";
        if (hb.length() > 0) ep += "域名\n" + hb;
        if (ib.length() > 0) ep += "IP\n" + ib;
        addCard("服务器端点", ep.length() == 0 ? "没有发现对外地址" : ep, 0xFF1B2230, true);

        String loc = locales.size() == 0 ? "只看到默认 values（没做多语言）" : join(locales);
        addCard("界面语言", loc, 0xFF1B2230);

        StringBuilder lg = new StringBuilder();
        lg.append("Java（dex 字节码）").append(dexs > 0 ? "  " + dexs + " 个文件" : "  无").append("\n");
        if (hasKotlin) lg.append("Kotlin（dex 里带 kotlin 元数据）  有\n");
        if (sos > 0) lg.append("C/C++（native .so）  ").append(sos).append(" 个\n");
        for (Map.Entry<String, Integer> m : scriptLang.entrySet())
            lg.append(m.getKey()).append("（脚本）  ").append(m.getValue()).append(" 个\n");
        StringBuilder fw = new StringBuilder();
        if (hasFlutter) fw.append("Flutter ");
        if (hasUnity) fw.append("Unity ");
        if (hasRn) fw.append("React Native ");
        if (hasCocos) fw.append("Cocos ");
        if (fw.length() > 0) lg.append("框架：").append(fw.toString());
        addCard("代码构成", lg.toString().trim(), 0xFF1B2230);

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < sus.size() && i < 8; i++) sb.append(sus.get(i)).append("\n");
        if (sus.size() > 8) sb.append("… 共 ").append(sus.size()).append(" 个\n");
        addCard("可疑文件", sb.length() == 0 ? "没有脚本或可执行文件落地" : sb.toString(), 0xFF1B2230);
        tvPath.setText("拆完了");
        StringBuilder all = new StringBuilder();
        all.append("包结构：文件 ").append(files).append(" 个，dex ").append(dexs).append("，so ").append(sos).append("\n");
        for (String c : certs) all.append(c).append("\n");
        for (String d : danger) all.append(d).append("\n");
        all.append("端点：").append(hosts).append(" ").append(ips).append("\n");
        all.append("语言：").append(locales).append("\n");
        all.append("可疑文件：").append(sus).append("\n");
        lastReport = all.toString();
    }

    private static String certInfo(byte[] data, String name, String fp) {
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            Collection<? extends Certificate> cs = cf.generateCertificates(new ByteArrayInputStream(data));
            StringBuilder sb = new StringBuilder();
            for (Certificate c : cs) {
                X509Certificate x = (X509Certificate) c;
                SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd");
                sb.append("主体：").append(x.getSubjectDN().getName()).append("\n");
                sb.append("签发：").append(x.getIssuerDN().getName()).append("\n");
                sb.append("有效期：").append(f.format(x.getNotBefore())).append(" 至 ")
                        .append(f.format(x.getNotAfter())).append("\n");
                sb.append("算法：").append(x.getSigAlgName()).append("\n");
                sb.append("指纹：").append(fp).append("\n");
            }
            return sb.length() == 0 ? (name + " 解析为空，指纹 " + fp) : sb.toString();
        } catch (Exception e) {
            return name + "\n（证书解析失败，指纹 " + fp + "）";
        }
    }

    private static String join(Set<String> set) {
        StringBuilder sb = new StringBuilder();
        int i = 0;
        for (String s : set) {
            if (i++ > 0) sb.append("、");
            sb.append(name(s));
        }
        return sb.toString();
    }

    private static String name(String code) {
        if (code.startsWith("zh")) return "中文";
        if (code.startsWith("en")) return "英文";
        if (code.startsWith("ja")) return "日文";
        if (code.startsWith("ko")) return "韩文";
        if (code.startsWith("ru")) return "俄文";
        if (code.startsWith("es")) return "西语";
        if (code.startsWith("fr")) return "法语";
        if (code.startsWith("de")) return "德语";
        if (code.startsWith("pt")) return "葡语";
        if (code.startsWith("ar")) return "阿语";
        if (code.startsWith("th")) return "泰语";
        if (code.startsWith("vi")) return "越南语";
        if (code.startsWith("in") || code.startsWith("id")) return "印尼语";
        return code;
    }

    private static String simple(String api) {
        int i = api.lastIndexOf('/');
        return i >= 0 ? api.substring(i + 1) : api;
    }

    private void addCard(String title, String body, int bg) {
        addCard(title, body, bg, false);
    }

    /** mono=true 用于端点、哈希这类逐行看的列表，等宽才对得齐。 */
    private void addCard(String title, String body, int bg, boolean mono) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        GradientDrawable g = new GradientDrawable();
        g.setColor(bg);
        g.setCornerRadius(dp(16));
        card.setBackground(g);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(12);
        card.setLayoutParams(lp);

        TextView t = new TextView(this);
        t.setText(title);
        t.setTextColor(0xFFE7E9EE);
        t.setTextSize(15);
        t.setTypeface(t.getTypeface(), 1);
        t.setLetterSpacing(0.02f);
        card.addView(t);

        TextView v = new TextView(this);
        v.setText(body);
        v.setTextColor(0xFFB9C1D0);
        v.setTextSize(13);
        v.setLineSpacing(dp(3), 1f);
        v.setTextIsSelectable(true);            // 端点、哈希能直接长按复制
        if (mono) v.setTypeface(android.graphics.Typeface.MONOSPACE);
        v.setPadding(0, dp(8), 0, 0);
        card.addView(v);
        box.addView(card);
    }

    private void bump(String k) {
        Integer v = scriptLang.get(k);
        scriptLang.put(k, v == null ? 1 : v + 1);
    }

    private int dp(int v) { return Math.round(getResources().getDisplayMetrics().density * v); }

    private static byte[] readAll(InputStream in, int cap) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        int n, tot = 0;
        while ((n = in.read(buf)) > 0) { tot += n; if (tot > cap) break; bo.write(buf, 0, n); }
        in.close();
        return bo.toByteArray();
    }

    private static int count(byte[] data, String key) {
        byte[] k = key.getBytes();
        int c = 0;
        outer:
        for (int i = 0; i + k.length <= data.length; i++) {
            for (int j = 0; j < k.length; j++) if (data[i + j] != k[j]) continue outer;
            c++;
        }
        return c;
    }

    private static String sha256OfFile(File f) {
        try {
            java.io.FileInputStream in = new java.io.FileInputStream(f);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            in.close();
            byte[] r = md.digest();
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < r.length; i++) sb.append(String.format("%02x", r[i]));
            return sb.toString();
        } catch (Exception e) { return ""; }
    }

    private static String sha256(byte[] d) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] r = md.digest(d);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < r.length; i++) sb.append(String.format("%02x", r[i]));
            return sb.toString();
        } catch (Exception e) { return ""; }
    }
}