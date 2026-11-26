package com.secbox.tool;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.InputStream;
import java.security.MessageDigest;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/** 撞库台：手动哈希 / 网址抓哈希 / 导入词表 / 深度模式。 */
public class CrackActivity extends Activity {

    private EditText etUrl, etHash, etSalt, etIter, etBudget;
    private android.widget.ProgressBar pb;
    private TextView tvProg;
    private TextView tvOut;
    private final Handler h = new Handler();
    private final StringBuilder log = new StringBuilder();
    private volatile boolean running;

    private static final String[] ROOT = (
        "admin root test guest user demo master superman batman qwerty password " +
        "hello hi love iloveyou woaini 5201314 xiaona dongxue xiaodong " +
        "chen wang li liu zhang yang zhao huang zhou wu xu sun ma zhu hu guo he " +
        "wei lai kai ming hua jun feng lin qing jia xin yan ping hong liang " +
        "welcome shadow sunshine princess football baseball michael jennifer " +
        "jordan harley hunter ranger buster thomas robert soccer andrew tigger " +
        "charlie barbie ginger chelsea cookie maverick apple banana orange lemon " +
        "monkey dragon tiger panda coffee flower summer winter spring autumn").split(" ");

    private static final String[] SUF = (
        " 1 2 3 4 5 6 7 8 9 0 11 12 21 123 321 111 000 666 888 999 520 1314 " +
        "1234 12345 123456 2020 2021 2022 2023 2024 2025 2026 " +
        "! @ # . _ - 123! 1234! @123 #123 abc").split(" ");

    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.crack);
        etUrl = (EditText) findViewById(R.id.url);
        etHash = (EditText) findViewById(R.id.hash);
        etSalt = (EditText) findViewById(R.id.salt);
        etIter = (EditText) findViewById(R.id.iter);
        etBudget = (EditText) findViewById(R.id.budget);
        pb = (android.widget.ProgressBar) findViewById(R.id.pb);
        tvProg = (TextView) findViewById(R.id.prog);
        tvOut = (TextView) findViewById(R.id.cout);

        findViewById(R.id.btnCrack).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                if (etHash.getText().toString().trim().length() == 0
                        && etUrl.getText().toString().trim().length() > 0) { scanUrl(false); return; }
                start(false);
            }
        });
        findViewById(R.id.btnDeep).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                if (etHash.getText().toString().trim().length() == 0
                        && etUrl.getText().toString().trim().length() > 0) { scanUrl(true); return; }
                start(true);
            }
        });
        findViewById(R.id.btnB64).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { b64(); }
        });
        findViewById(R.id.btnSelf).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { selfTest(); }
        });
        findViewById(R.id.btnImport).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("text/*");
                startActivityForResult(i, 11);
            }
        });
        findViewById(R.id.btnHashScan).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { scanUrl(false); }
        });

        say("三种用法：");
        say("  1) 粘哈希 → 撞库（9.7 万条规则词表）");
        say("  2) 填网址 → 抓页面里的哈希并撞库（只看，不发登录请求）");
        say("  3) 导入词表 → 用你自己的字典；深度模式 = 词根 × 0-99999");
        say("提示：只填了网址就点「撞库」或「深度模式」，会自动抓页面里的哈希再撞。");
    }

    private File imported() { return new File(getFilesDir(), "wordlist.txt"); }

    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req != 11 || res != RESULT_OK || data == null || data.getData() == null) return;
        try {
            Uri u = data.getData();
            InputStream in = getContentResolver().openInputStream(u);
            FileOutputStream fo = new FileOutputStream(imported());
            byte[] buf = new byte[65536];
            int n, lines = 0;
            long total = 0;
            while ((n = in.read(buf)) > 0) {
                fo.write(buf, 0, n);
                total += n;
                for (int i = 0; i < n; i++) if (buf[i] == 10) lines++;
                if (total > 300L * 1024 * 1024) break;
            }
            fo.close();
            in.close();
            say("词表已导入：约 " + lines + " 行，" + (total / 1048576) + " MB");
        } catch (Exception e) {
            say("导入失败：" + e.getMessage());
        }
    }

    private void selfTest() {
        new Thread(new Runnable() {
            public void run() {
                String target = hex("MD5", "hello123");
                long t0 = System.currentTimeMillis();
                int n = 0;
                String hit = null;
                for (int i = 0; i < ROOT.length && hit == null; i++) {
                    n++;
                    if (hex("MD5", ROOT[i]).equals(target)) hit = ROOT[i];
                    for (int j = 0; j < SUF.length && hit == null; j++) {
                        n++;
                        if (hex("MD5", ROOT[i] + SUF[j]).equals(target)) hit = ROOT[i] + SUF[j];
                    }
                }
                say("【自检】目标 " + target.substring(0, 10) + "…（hello123）");
                say(hit != null ? "引擎正常：" + n + " 次命中，" + (System.currentTimeMillis() - t0) + " 毫秒"
                        : "引擎异常：" + n + " 次没命中");
            }
        }).start();
    }

    private void b64() {
        final String s = etHash.getText().toString().trim();
        new Thread(new Runnable() {
            public void run() {
                try {
                    byte[] raw = android.util.Base64.decode(s, android.util.Base64.DEFAULT);
                    String t = new String(raw, "UTF-8");
                    boolean ok = true;
                    for (int i = 0; i < t.length(); i++) {
                        char c = t.charAt(i);
                        if (c < 32 && c != 10 && c != 9) ok = false;
                    }
                    say(ok ? "Base64 解出：" + t : "解出来的不是可读文本");
                } catch (Exception e) {
                    say("不是合法 Base64");
                }
            }
        }).start();
    }

    private void scanUrl(final boolean deep) {
        final String url = etUrl.getText().toString().trim();
        if (url.length() == 0) { say("先填网址"); return; }
        say("抓取 " + url);
        new Thread(new Runnable() {
            public void run() {
                try {
                    Fetcher.Resp r = Fetcher.get(url, 20000, null);
                    if (r.code <= 0) { say("抓取失败：" + r.err); return; }
                    java.util.Set<String> found = new java.util.LinkedHashSet<String>();
                    java.util.regex.Matcher m = java.util.regex.Pattern
                            .compile("[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}").matcher(r.body);
                    while (m.find() && found.size() < 30) {
                        int a = Math.max(0, m.start() - 80);
                        String ctx = r.body.substring(a, Math.min(r.body.length(), m.end() + 40)).toLowerCase();
                        if (ctx.contains("cloudflare") || ctx.contains("beacon")
                                || ctx.contains("polyfill") || ctx.contains("integrity=")) continue;
                        found.add(m.group().toLowerCase());
                    }
                    say("页面 " + r.code + "，" + r.body.length() + " 字节，疑似哈希 " + found.size() + " 条");
                    if (found.isEmpty()) { say("没找到 32/40/64 位的十六进制串"); return; }
                    say(deep ? "用深度模式（每条约 900 万次，最多 20 秒）" : "用规则词表");
                    int hitN = 0, idx = 0;
                    for (String hh : found) {
                        idx++;
                        String algo = hh.length() == 32 ? "MD5" : (hh.length() == 40 ? "SHA-1" : "SHA-256");
                        long t0 = System.currentTimeMillis();
                        String hit = null;
                        if (deep) {
                            outer3:
                            for (int i = 0; i < ROOT.length; i++) {
                                for (int n = 0; n <= 99999; n++) {
                                    if (hex(algo, ROOT[i] + n).equals(hh)) { hit = ROOT[i] + n; break outer3; }
                                    if ((n & 1023) == 0 && System.currentTimeMillis() - t0 > 20000) break outer3;
                                }
                            }
                        } else {
                            for (int i = 0; i < ROOT.length && hit == null; i++) {
                                if (hex(algo, ROOT[i]).equals(hh)) hit = ROOT[i];
                                for (int j = 0; j < SUF.length && hit == null; j++) {
                                    if (hex(algo, ROOT[i] + SUF[j]).equals(hh)) hit = ROOT[i] + SUF[j];
                                }
                            }
                        }
                        if (hit != null) hitN++;
                        say("  " + idx + ". " + hh.substring(0, 12) + "… [" + algo + "] "
                                + (hit != null ? "撞开 → " + hit + "（" + (System.currentTimeMillis() - t0) + " 毫秒）"
                                : "未命中（" + (System.currentTimeMillis() - t0) + " 毫秒）"));
                    }
                    say("小结：" + found.size() + " 条里撞开 " + hitN + " 条"
                            + (hitN > 0 ? "，这站把密码校验放在了谁都能读到的地方" : "，未命中不代表安全"));
                } catch (Exception e) {
                    say("出错：" + e.getMessage());
                }
            }
        }).start();
    }

    private void start(final boolean deep) {
        final String hh = etHash.getText().toString().trim().toLowerCase();
        final String salt = etSalt.getText().toString().trim();
        int it;
        try { it = Integer.parseInt(etIter.getText().toString().trim()); }
        catch (Exception e) { it = 0; }
        final int iter = it;
        if (hh.length() == 0) { say("先粘哈希"); return; }
        if (hh.length() != 32 && hh.length() != 40 && hh.length() != 64) {
            say("长度 " + hh.length() + "，认不出类型（要 32/40/64 位）");
            return;
        }
        if (running) { say("上一轮还在跑"); return; }
        running = true;
        new Thread(new Runnable() {
            public void run() {
                try { ruleAttack(hh, salt, iter, deep); }
                catch (Exception e) { say("出错：" + e.getMessage()); }
                finally { running = false; }
            }
        }).start();
    }

    private void work(String hash, String salt, int iter, boolean deep) throws Exception {
        String algo = hash.length() == 32 ? "MD5" : (hash.length() == 40 ? "SHA-1" : "SHA-256");
        File imp = imported();
        say("类型 " + algo + (salt.length() > 0 ? "，盐 " + salt : "，无盐")
                + (iter > 0 ? "，PBKDF2×" + iter : "")
                + (imp.exists() ? "，用导入词表" : (deep ? "，深度模式" : "，规则词表")));
        long t0 = System.currentTimeMillis();
        long budget = iter > 0 ? 60000 : 90000;
        int tries = 0;
        String hit = null;

        if (imp.exists()) {
            BufferedReader br = new BufferedReader(new FileReader(imp));
            String line;
            while ((line = br.readLine()) != null) {
                if (line.length() == 0) continue;
                tries++;
                if (match(algo, salt, iter, line, hash)) { hit = line; break; }
                if ((tries & 1023) == 0 && System.currentTimeMillis() - t0 > budget) break;
            }
            br.close();
        } else if (deep) {
            outer:
            for (int i = 0; i < ROOT.length; i++) {
                for (int n = 0; n <= 99999; n++) {
                    String cand = ROOT[i] + n;
                    tries++;
                    if (match(algo, salt, iter, cand, hash)) { hit = cand; break outer; }
                    if ((tries & 1023) == 0 && System.currentTimeMillis() - t0 > budget) break outer;
                }
            }
        } else {
            outer2:
            for (int i = 0; i < ROOT.length; i++) {
                if (match(algo, salt, iter, ROOT[i], hash)) { hit = ROOT[i]; tries++; break; }
                tries++;
                for (int j = 0; j < SUF.length; j++) {
                    String cand = ROOT[i] + SUF[j];
                    tries++;
                    if (match(algo, salt, iter, cand, hash)) { hit = cand; break outer2; }
                    if ((tries & 255) == 0 && System.currentTimeMillis() - t0 > budget) break outer2;
                }
            }
        }

        long ms = System.currentTimeMillis() - t0;
        say(hit != null ? "命中：" + hit + "（试 " + tries + " 条，" + ms + " 毫秒）"
                : "未命中（试 " + tries + " 条，" + ms + " 毫秒，预算到或词表跑完）");
        if (hit == null) say("未命中不代表安全：可能词表没收录，或加了盐、换了算法。");
    }

    private boolean match(String algo, String salt, int iter, String cand, String hash) throws Exception {
        String v = iter > 0 ? pbkdf2(cand, salt, iter) : hex(algo, salt.length() > 0 ? salt + cand : cand);
        return v.equals(hash);
    }

    /** 供站点体检调用：词根 + 常见后缀，快速撞一条。 */
    public static String quickCrack(String h) {
        if (h == null) return null;
        h = h.toLowerCase();
        if (h.length() != 32 && h.length() != 40 && h.length() != 64) return null;
        String algo = h.length() == 32 ? "MD5" : (h.length() == 40 ? "SHA-1" : "SHA-256");
        for (int i = 0; i < ROOT.length; i++) {
            if (hex(algo, ROOT[i]).equals(h)) return ROOT[i];
            for (int j = 0; j < SUF.length; j++) {
                String c = ROOT[i] + SUF[j];
                if (hex(algo, c).equals(h)) return c;
            }
        }
        return null;
    }

    private static String hex(String algo, String s) {
        try {
            byte[] r = MessageDigest.getInstance(algo).digest(s.getBytes("UTF-8"));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < r.length; i++) sb.append(String.format("%02x", r[i]));
            return sb.toString();
        } catch (Exception e) { return ""; }
    }

    private static String pbkdf2(String pw, String salt, int iter) {
        try {
            PBEKeySpec spec = new PBEKeySpec(pw.toCharArray(), salt.getBytes("UTF-8"), iter, 256);
            byte[] r = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec).getEncoded();
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < r.length; i++) sb.append(String.format("%02x", r[i]));
            return sb.toString();
        } catch (Exception e) { return ""; }
    }

    /** 规则攻击：词根（含网址关键词）× 数字 0-999999 × leet/大小写变体。 */
    private void ruleAttack(String hash, String salt, int iter, boolean deep) throws Exception {
        String algo = hash.length() == 32 ? "MD5" : (hash.length() == 40 ? "SHA-1" : "SHA-256");
        long budget;
        try { budget = Long.parseLong(etBudget.getText().toString().trim()) * 10000L; }
        catch (Exception e) { budget = 10000000L; }
        if (budget <= 0) budget = 10000000L;
        if (!deep) budget = Math.min(budget, 3000000L);
        java.util.List<String> bases = new java.util.ArrayList<String>();
        for (int i = 0; i < ROOT.length; i++) bases.add(ROOT[i]);
        bases.addAll(hostBases(etUrl.getText().toString().trim()));
        say("规则攻击 · 类型 " + algo + (salt.length() > 0 ? "，盐 " + salt : "")
                + (iter > 0 ? "，PBKDF2×" + iter : ""));
        say("词根 " + bases.size() + " 个（含网址关键词），预算 " + (budget / 10000) + " 万次");

        long t0 = System.currentTimeMillis();
        long tries = 0;
        String hit = null;
        String[] SYM = {"", "!", "@", "#", ".", "@123", "123!", "!@#", "520", "1314"};
        outer:
        for (int bi = 0; bi < bases.size(); bi++) {
            String b = bases.get(bi);
            String[] forms = {b, cap(b), leet(b), b.toUpperCase()};
            for (int fi = 0; fi < forms.length; fi++) {
                String v = forms[fi];
                for (int si = 0; si < SYM.length; si++) {
                    String head = v + SYM[si];
                    for (int n = 0; n <= 999999; n++) {
                        String cand = n == 0 ? head : head + n;
                        tries++;
                        if (match(algo, salt, iter, cand, hash)) { hit = cand; break outer; }
                        if ((tries & 8191) == 0) {
                            progress(tries, budget);
                            if (tries >= budget || System.currentTimeMillis() - t0 > 600000) break outer;
                        }
                    }
                }
            }
            progress(tries, budget);
        }

        long ms = System.currentTimeMillis() - t0;
        progress(tries, budget);
        say(hit != null ? "命中：" + hit + "（试 " + tries + " 条，" + (ms / 1000) + " 秒）"
                : "未命中（试 " + tries + " 条，" + (ms / 1000) + " 秒；预算或时间用完）");
        if (hit == null) say("未命中不代表安全：可能词表没覆盖，或加了盐、换了算法。");
    }

    private void progress(final long tries, final long budget) {
        final int pct = (int) Math.min(100, tries * 100 / Math.max(1, budget));
        h.post(new Runnable() {
            public void run() {
                pb.setProgress(pct);
                tvProg.setText(pct + "%  ·  " + (tries / 10000) + " 万次");
            }
        });
    }

    private static String cap(String s) {
        return s.length() == 0 ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    private static String leet(String s) {
        return s.replace('a', '4').replace('e', '3').replace('i', '1')
                .replace('o', '0').replace('s', '5');
    }

    /** 从网址里猜词根：jfans.top → jfans；xx-helper.com → xxhelper。 */
    private static java.util.List<String> hostBases(String url) {
        java.util.List<String> out = new java.util.ArrayList<String>();
        if (url == null || url.length() == 0) return out;
        String h = url;
        int p = h.indexOf("://");
        if (p >= 0) h = h.substring(p + 3);
        int s = h.indexOf('/');
        if (s >= 0) h = h.substring(0, s);
        int c = h.indexOf(':');
        if (c >= 0) h = h.substring(0, c);
        String[] parts = h.split("[.\\-]");
        for (int i = 0; i < parts.length; i++) {
            String t = parts[i].toLowerCase();
            if (t.length() < 3) continue;
            if (t.equals("www") || t.equals("com") || t.equals("net") || t.equals("org")) continue;
            if (t.equals("top") || t.equals("site") || t.equals("cn") || t.equals("xyz")) continue;
            out.add(t);
        }
        return out;
    }

    private void say(final String s) {
        h.post(new Runnable() {
            public void run() {
                if (log.length() > 0) log.append('\n');
                log.append(s);
                tvOut.setText(log.toString());
            }
        });
    }
}