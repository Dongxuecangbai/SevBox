package com.secbox.tool;

import android.content.Context;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.net.Uri;
import android.provider.DocumentsContract;

import java.io.OutputStream;

/** 用 SAF 把抓取结果写到用户挑的目录（/sdcard/下载/xxx 这种）。 */
public final class SafStore {

    private final Context ctx;
    private final Uri tree;

    public SafStore(Context c) {
        ctx = c;
        SharedPreferences sp = c.getSharedPreferences("secbox", 0);
        String s = sp.getString("tree", "");
        tree = s.length() == 0 ? null : Uri.parse(s);
    }

    public static void remember(Context c, Uri t) {
        c.getSharedPreferences("secbox", 0).edit().putString("tree", t.toString()).apply();
    }

    public boolean ready() { return tree != null; }

    public String label() { return tree == null ? "" : tree.getLastPathSegment(); }

    public Uri dir(String name) throws Exception {
        Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(tree,
                DocumentsContract.getTreeDocumentId(tree));
        Cursor cur = ctx.getContentResolver().query(children,
                new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                        DocumentsContract.Document.COLUMN_DISPLAY_NAME}, null, null, null);
        String found = null;
        if (cur != null) {
            while (cur.moveToNext()) {
                if (name.equals(cur.getString(1))) {
                    found = cur.getString(0);
                    break;
                }
            }
            cur.close();
        }
        if (found != null) return DocumentsContract.buildDocumentUriUsingTree(tree, found);
        return DocumentsContract.createDocument(ctx.getContentResolver(), children,
                "vnd.android.document/directory", name);
    }

    public Uri file(Uri parent, String name, String mime) throws Exception {
        return DocumentsContract.createDocument(ctx.getContentResolver(), parent, mime, name);
    }

    public OutputStream out(Uri file) throws Exception {
        return ctx.getContentResolver().openOutputStream(file);
    }

    public void write(Uri parent, String name, String mime, String text) throws Exception {
        Uri f = file(parent, name, mime);
        OutputStream os = out(f);
        os.write(text.getBytes("UTF-8"));
        os.close();
    }
}