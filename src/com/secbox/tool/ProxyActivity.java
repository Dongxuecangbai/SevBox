package com.secbox.tool;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;

import java.util.List;

/** 代理线：一行一条，启用后抓取走代理。 */
public class ProxyActivity extends Activity {

    private EditText etList;
    private TextView tvOut;
    private final Handler h = new Handler();
    private final StringBuilder log = new StringBuilder();

    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.proxy);
        etList = (EditText) findViewById(R.id.plist);
        tvOut = (TextView) findViewById(R.id.pout);
        etList.setText(ProxyStore.raw(this));
        tvOut.setText(ProxyStore.enabled(this) ? "状态：已启用" : "状态：未启用");

        findViewById(R.id.btnPSave).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                ProxyStore.save(ProxyActivity.this, etList.getText().toString());
                List<ProxyStore.Entry> l = ProxyStore.parse(ProxyActivity.this);
                say("已保存 " + l.size() + " 条，格式：host:port 或 http://user:pass@host:port");
            }
        });
        findViewById(R.id.btnPOn).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                ProxyStore.setEnabled(ProxyActivity.this, true);
                say("已启用：抓取会轮流走代理");
            }
        });
        findViewById(R.id.btnPOff).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                ProxyStore.setEnabled(ProxyActivity.this, false);
                say("已关闭：全部直连");
            }
        });
        findViewById(R.id.btnPTest).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { test(); }
        });
    }

    private void test() {
        ProxyStore.save(this, etList.getText().toString());
        final List<ProxyStore.Entry> l = ProxyStore.parse(this);
        if (l.isEmpty()) { say("列表是空的"); return; }
        ProxyStore.setEnabled(this, true);
        say("测 " + l.size() + " 条（依次当唯一代理试一下 ipify）…");
        new Thread(new Runnable() {
            public void run() {
                String old = ProxyStore.raw(ProxyActivity.this);
                boolean oldOn = ProxyStore.enabled(ProxyActivity.this);
                for (int i = 0; i < l.size(); i++) {
                    ProxyStore.save(ProxyActivity.this, l.get(i).raw);
                    Fetcher.Resp r = Fetcher.get("https://api.ipify.org", 12000, null);
                    say((r.code > 0 ? "  可用 · " + r.body.trim() : "  不可用 · " + r.err)
                            + "   ← " + l.get(i).raw);
                }
                ProxyStore.save(ProxyActivity.this, old);
                ProxyStore.setEnabled(ProxyActivity.this, oldOn);
            }
        }).start();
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