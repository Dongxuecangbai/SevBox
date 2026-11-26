package com.secbox.tool;

import android.app.Activity;
import android.content.Intent;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.File;
import java.io.FileInputStream;

/** 报告：直接列出抓取/拆解产生的文件，点开看内容。 */
public class ReportsActivity extends Activity {

    private LinearLayout box;
    private TextView tvBody;
    private File shown;

    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.reports);
        box = (LinearLayout) findViewById(R.id.list);
        tvBody = (TextView) findViewById(R.id.body);
        findViewById(R.id.btnShare).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                if (shown == null || tvBody.getText().length() == 0) return;
                Intent i = new Intent(Intent.ACTION_SEND);
                i.setType("text/plain");
                i.putExtra(Intent.EXTRA_SUBJECT, shown.getName());
                String share = tvBody.getText().toString();
                if (share.length() > 60000) share = share.substring(0, 60000) + "\n…（报告太长，已截断，完整内容在文件里）";
                i.putExtra(Intent.EXTRA_TEXT, share);
                startActivity(Intent.createChooser(i, "分享报告"));
            }
        });
        android.widget.CheckBox cb = (android.widget.CheckBox) findViewById(R.id.cbMask);
        cb.setChecked(getSharedPreferences("secbox", 0).getBoolean("mask_keys", true));
        cb.setOnCheckedChangeListener(new android.widget.CompoundButton.OnCheckedChangeListener() {
            public void onCheckedChanged(android.widget.CompoundButton b, boolean on) {
                getSharedPreferences("secbox", 0).edit().putBoolean("mask_keys", on).apply();
                HtmlSplit.maskOn = on;
            }
        });

        findViewById(R.id.btnClearAll).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { confirmClearAll(); }
        });
        list();
    }

    private void confirmClearAll() {
        new android.app.AlertDialog.Builder(this)
                .setTitle("清空报告")
                .setMessage("所有抓取和拆解结果都会删掉，确定吗？")
                .setPositiveButton("删", new android.content.DialogInterface.OnClickListener() {
                    public void onClick(android.content.DialogInterface d, int w) {
                        File root = new File(getExternalFilesDir(null), "SecBox");
                        deleteRec(root);
                        root.mkdirs();
                        tvBody.setText("");
                        list();
                    }
                })
                .setNegativeButton("算了", null)
                .show();
    }

    /** 从体检/抓取页返回时刷新列表，不然看到的是旧报告。 */
    @Override
    protected void onResume() {
        super.onResume();
        list();
    }

    private static void deleteRec(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] cs = f.listFiles();
            if (cs != null) for (int i = 0; i < cs.length; i++) deleteRec(cs[i]);
        }
        f.delete();
    }

    private void list() {
        box.removeAllViews();
        File root = new File(getExternalFilesDir(null), "SecBox");
        if (!root.exists()) {
            addRow("还没有报告。先去抓一次前端，报告会自动存到这里。", null);
            return;
        }
        walk(root, 0);
    }

    private void walk(File d, int depth) {
        File[] fs = d.listFiles();
        if (fs == null) return;
        java.util.Arrays.sort(fs);
        for (int i = 0; i < fs.length; i++) {
            final File f = fs[i];
            if (f.isDirectory()) {
                addRow("📁 " + f.getName(), null);
                if (depth < 2) walk(f, depth + 1);
            } else {
                long len = f.length();
                addRow(f.getName() + "   " + (len < 1024 ? len + " 字节" : (len / 1024) + " KB"), f);
            }
        }
    }

    private void addRow(String label, final File f) {
        TextView t = new TextView(this);
        t.setText(label);
        t.setTextColor(f == null ? 0xFF8A92A2 : 0xFFE7E9EE);
        t.setTextSize(14);
        t.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable g = new GradientDrawable();
        g.setColor(0xFF1B2230);
        g.setCornerRadius(dp(10));
        t.setBackground(g);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(6);
        t.setLayoutParams(lp);
        if (f != null) {
            t.setOnClickListener(new View.OnClickListener() {
                public void onClick(View v) { open(f); }
            });
            t.setOnLongClickListener(new View.OnLongClickListener() {
                public boolean onLongClick(View v) {
                    new android.app.AlertDialog.Builder(ReportsActivity.this)
                            .setTitle("删除 " + f.getName() + " ?")
                            .setPositiveButton("删", new android.content.DialogInterface.OnClickListener() {
                                public void onClick(android.content.DialogInterface d, int w) {
                                    deleteRec(f);
                                    tvBody.setText("");
                                    shown = null;
                                    list();
                                }
                            })
                            .setNegativeButton("算了", null)
                            .show();
                    return true;
                }
            });
        }
        box.addView(t);
    }

    private void open(File f) {
        shown = f;
        try {
            long len = Math.min(f.length(), 200 * 1024);
            FileInputStream in = new FileInputStream(f);
            byte[] buf = new byte[(int) len];
            int off = 0, r;
            while (off < buf.length && (r = in.read(buf, off, buf.length - off)) > 0) off += r;
            in.close();
            tvBody.setText(new String(buf, 0, off, "UTF-8"));
        } catch (Exception e) {
            tvBody.setText("读不了：" + e.getMessage());
        }
    }

    private int dp(int v) { return Math.round(getResources().getDisplayMetrics().density * v); }
}