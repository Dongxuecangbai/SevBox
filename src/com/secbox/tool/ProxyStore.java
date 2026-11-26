package com.secbox.tool;

import android.content.Context;
import android.content.SharedPreferences;

import java.net.InetSocketAddress;
import java.net.Proxy;
import java.util.ArrayList;
import java.util.List;

/** 代理池：一行一条 host:port 或 http://user:pass@host:port 。 */
public final class ProxyStore {

    public static final class Entry {
        public String host;
        public int port;
        public String user;
        public String pass;
        public String raw;
        public boolean dead;
    }

    private ProxyStore() { }

    private static SharedPreferences sp(Context c) {
        return c.getSharedPreferences("secbox", 0);
    }

    public static boolean enabled(Context c) {
        return sp(c).getBoolean("proxy_on", false);
    }

    public static void setEnabled(Context c, boolean on) {
        sp(c).edit().putBoolean("proxy_on", on).apply();
    }

    public static String raw(Context c) { return sp(c).getString("proxy_list", ""); }

    public static void save(Context c, String text) {
        sp(c).edit().putString("proxy_list", text).apply();
    }

    public static List<Entry> parse(Context c) {
        List<Entry> out = new ArrayList<Entry>();
        String[] lines = raw(c).split("\n");
        for (int i = 0; i < lines.length; i++) {
            String s = lines[i].trim();
            if (s.length() == 0 || s.startsWith("#")) continue;
            Entry e = new Entry();
            e.raw = s;
            String t = s;
            if (t.contains("://")) {
                String scheme = t.substring(0, t.indexOf("://"));
                t = t.substring(t.indexOf("://") + 3);
                if (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https")) {
                    continue; // 只支持 http 代理
                }
                int at = t.indexOf('@');
                if (at > 0) {
                    String cred = t.substring(0, at);
                    t = t.substring(at + 1);
                    int c2 = cred.indexOf(':');
                    if (c2 > 0) { e.user = cred.substring(0, c2); e.pass = cred.substring(c2 + 1); }
                    else e.user = cred;
                }
            }
            int colon = t.indexOf(':');
            if (colon <= 0) continue;
            try {
                e.host = t.substring(0, colon).trim();
                e.port = Integer.parseInt(t.substring(colon + 1).trim().replaceAll("[^0-9]", ""));
            } catch (Exception ex) { continue; }
            if (e.host.length() > 0 && e.port > 0) out.add(e);
        }
        return out;
    }

    /** 取一条可用代理；没有返回 null。 */
    public static Entry pick(Context c) {
        List<Entry> list = parse(c);
        if (list.isEmpty()) return null;
        for (int i = 0; i < list.size() * 2; i++) {
            Entry e = list.get((int) (Math.random() * list.size()));
            if (!e.dead) return e;
        }
        return list.get(0);
    }

    public static Proxy toProxy(Entry e) {
        return new Proxy(Proxy.Type.HTTP, new InetSocketAddress(e.host, e.port));
    }

    public static String authHeader(Entry e) {
        if (e.user == null) return null;
        String s = e.user + ":" + (e.pass == null ? "" : e.pass);
        return "Basic " + android.util.Base64.encodeToString(s.getBytes(), android.util.Base64.NO_WRAP);
    }
}