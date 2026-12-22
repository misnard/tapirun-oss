package dev.tapirun.driver;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.Instrumentation;
import android.app.UiAutomation;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Point;
import android.graphics.Rect;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Bundle;
import android.os.SystemClock;
import android.util.Base64;
import android.view.InputDevice;
import android.view.MotionEvent;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityNodeInfo;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import org.json.JSONArray;
import org.json.JSONObject;

/** Instruments only this package. The app being tested needs no test build or library. */
public final class Bridge extends Instrumentation {
    private UiAutomation ui;
    private String nonce;
    private int count;
    private int lastX = -1, lastY = -1;

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        nonce = args.getString("nonce");
        start();
    }

    @Override public void onStart() {
        try {
            ui = getUiAutomation();
            AccessibilityServiceInfo info = ui.getServiceInfo();
            info.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS;
            ui.setServiceInfo(info);
            serve();
        } catch (Exception e) {
            finish(1, new Bundle());
            return;
        }
        finish(0, new Bundle());
    }

    private void serve() throws Exception {
        try (LocalServerSocket server = new LocalServerSocket("tapirun." + nonce)) {
            while (true) {
                try (LocalSocket connection = server.accept()) {
                    int uid = connection.getPeerCredentials().getUid();
                    if (uid != 0 && uid != 2000) continue;
                    connection.setSoTimeout(15000);
                    BufferedReader in = new BufferedReader(new InputStreamReader(
                        connection.getInputStream(), StandardCharsets.UTF_8));
                    PrintWriter out = new PrintWriter(connection.getOutputStream(), true);
                    if (!nonce.equals(in.readLine())) continue;
                    out.println("ready");
                    connection.setSoTimeout(0);
                    String line;
                    while ((line = in.readLine()) != null) {
                        String op = "";
                        try {
                            JSONObject request = new JSONObject(line);
                            op = request.getString("op");
                            if ("close".equals(op)) return;
                            out.println(handle(request).toString());
                        } catch (Exception e) {
                            // Never return typed text in a diagnostic.
                            String message = "Android UI operation failed.";
                            if ("text".equals(op))
                                message = "Cannot set text. Check that an editable control has focus.";
                            if ("press".equals(op) || "tap".equals(op) || "drag".equals(op))
                                message = "Android did not confirm the entire gesture. Check the screen before retrying.";
                            out.println(new JSONObject().put("error", message).toString());
                        }
                    }
                    return;
                } catch (java.io.IOException ignored) {
                    // Host may disconnect before the initial handshake.
                }
            }
        }
    }

    // Some Compose releases report focus on the parent AndroidComposeView.
    // Use the last tapped editable descendant only inside that same window.
    private AccessibilityNodeInfo editableAt(AccessibilityNodeInfo node, int depth) {
        if (node == null || depth > 64 || ++count > 2500) return null;
        Rect box = new Rect();
        node.getBoundsInScreen(box);
        if (node.isEditable() && node.isVisibleToUser()
                && (node.isFocused() || box.contains(lastX, lastY))) return node;
        for (int i = 0; i < node.getChildCount(); ++i) {
            AccessibilityNodeInfo match = editableAt(node.getChild(i), depth + 1);
            if (match != null) return match;
        }
        return null;
    }

    // Resize previews before crossing the ADB tunnel. Full-resolution captures
    // use screencap on the verified transport, including when this fails.
    private JSONObject preview(int width) throws Exception {
        if (width < 128 || width > 1024) throw new IllegalArgumentException();
        Bitmap frame = ui.takeScreenshot();
        if (frame == null) throw new IllegalStateException();
        Bitmap scaled = null;
        try {
            width = Math.min(width, frame.getWidth());
            int height = Math.round(frame.getHeight() * (float) width / frame.getWidth());
            if (height < 1 || height > 4096) throw new IllegalArgumentException();
            scaled = Bitmap.createScaledBitmap(frame, width, height, true);
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            if (!scaled.compress(Bitmap.CompressFormat.JPEG, 88, bytes)
                    || bytes.size() > 3 * 1024 * 1024) throw new IllegalStateException();
            return new JSONObject().put("jpeg", Base64.encodeToString(
                    bytes.toByteArray(), Base64.NO_WRAP));
        } finally {
            if (scaled != null && scaled != frame) scaled.recycle();
            frame.recycle();
        }
    }

    private JSONObject handle(JSONObject req) throws Exception {
        String op = req.getString("op");
        JSONObject data = new JSONObject();
        if (android.os.Build.VERSION.SDK_INT >= 34 && (op.equals("inspect") || op.equals("text")))
            ui.clearCache();
        if (op.equals("preview")) return preview(req.getInt("width"));
        if (op.equals("rotation")) {
            WindowManager wm = (WindowManager) getContext().getSystemService(Context.WINDOW_SERVICE);
            return data.put("turn", wm.getDefaultDisplay().getRotation());
        }
        if (op.equals("idle")) {
            try {
                ui.waitForIdle(320, 1500);
            } catch (java.util.concurrent.TimeoutException ignored) {
                // A running timer or animated view can continuously announce changes.
            }
            return data;
        }
        if (op.equals("inspect")) {
            AccessibilityNodeInfo node = ui.getRootInActiveWindow();
            if (node == null) return data.put("loading", true);
            WindowManager wm = (WindowManager) getContext().getSystemService(Context.WINDOW_SERVICE);
            Point display = new Point();
            wm.getDefaultDisplay().getRealSize(display);
            count = 0;
            JSONObject screen = new JSONObject().put("role", "application")
                .put("frame", new JSONArray(new int[]{0, 0, display.x, display.y}))
                .put("children", new JSONArray().put(tree(node, 0)));
            return data.put("root", screen).put("package", node.getPackageName());
        }
        if (op.equals("text")) {
            AccessibilityNodeInfo field = null;
            for (int i = 0; i < 10 && field == null; ++i) {
                field = ui.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
                if (field == null || !field.isEditable()) {
                    count = 0;
                    field = editableAt(ui.getRootInActiveWindow(), 0);
                }
                if (field == null) SystemClock.sleep(80);
            }
            if (field == null) throw new IllegalStateException();
            String text = req.getString("text");
            if (!field.isPassword() && !field.isShowingHintText() && field.getText() != null) {
                String old = field.getText().toString();
                int start = field.getTextSelectionStart(), end = field.getTextSelectionEnd();
                if (start < 0 || end < start || end > old.length()) start = end = old.length();
                text = old.substring(0, start) + text + old.substring(end);
            }
            Bundle args = new Bundle();
            args.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text);
            if (!field.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args))
                throw new IllegalStateException();
        } else if (op.equals("tap") || op.equals("press") || op.equals("drag")) {
            float x = (float) req.getDouble("x"), y = (float) req.getDouble("y");
            float dx = (float) req.optDouble("x2", x) - x, dy = (float) req.optDouble("y2", y) - y;
            long ms = Math.round(req.optDouble("duration", 0.045) * 1000);
            if (op.equals("drag")) ms = Math.round(1000 * Math.hypot(dx, dy) / req.getDouble("velocity"));
            lastX = (int) x;
            lastY = (int) y;
            long start = SystemClock.uptimeMillis();
            touch(start, MotionEvent.ACTION_DOWN, x, y);
            try {
                while (true) {
                    long elapsed = SystemClock.uptimeMillis() - start;
                    if (elapsed >= ms) break;
                    SystemClock.sleep(Math.min(ms - elapsed, 16));
                    if (op.equals("drag")) {
                        float t = Math.min(1f, (SystemClock.uptimeMillis() - start) / (float) ms);
                        touch(start, MotionEvent.ACTION_MOVE, x + dx * t, y + dy * t);
                    }
                }
            } finally {
                touch(start, MotionEvent.ACTION_UP, x + dx, y + dy);
            }
        } else {
            throw new IllegalArgumentException();
        }
        return data;
    }

    private void touch(long down, int action, float x, float y) {
        MotionEvent event = MotionEvent.obtain(down, SystemClock.uptimeMillis(), action, x, y, 0);
        event.setSource(InputDevice.SOURCE_TOUCHSCREEN);
        try {
            if (!ui.injectInputEvent(event, action != MotionEvent.ACTION_MOVE))
                throw new IllegalStateException();
        } finally {
            event.recycle();
        }
    }

    private static void string(JSONObject obj, String key, CharSequence value) throws Exception {
        if (value != null && value.length() > 0) {
            obj.put(key, value.subSequence(0, Math.min(4096, value.length())).toString());
        }
    }

    private JSONObject tree(AccessibilityNodeInfo n, int depth) throws Exception {
        count++;
        JSONObject out = new JSONObject();
        Rect r = new Rect();
        n.getBoundsInScreen(r);
        out.put("frame", new JSONArray(new int[]{r.left, r.top, r.width(), r.height()}));
        String type = String.valueOf(n.getClassName());
        String role = n.isPassword() ? "secureTextField" : n.isEditable() ? "textField"
            : type.endsWith("Switch") ? "switch" : n.isCheckable() ? "checkBox"
            : n.isClickable() || type.endsWith("Button") ? "button"
            : n.isScrollable() ? "scrollView" : n.getText() != null ? "staticText" : "group";
        out.put("role", role);
        string(out, "id", n.getViewIdResourceName());
        string(out, "label", n.getContentDescription());
        string(out, "placeholder", n.getHintText());
        if (!n.isPassword()) {
            string(out, n.isEditable() || out.has("label") ? "value" : "label", n.getText());
            if (android.os.Build.VERSION.SDK_INT >= 30 && !out.has("value")) {
                string(out, "value", n.getStateDescription());
            }
        }
        if (!n.isEnabled()) out.put("enabled", false);
        if (n.isSelected() || n.isChecked()) out.put("selected", true);
        if (n.isFocused()) out.put("focused", true);
        JSONArray children = new JSONArray();
        for (int i = 0; i < n.getChildCount() && count < 2500 && depth < 64; ++i) {
            AccessibilityNodeInfo child = n.getChild(i);
            if (child != null && child.isVisibleToUser()) children.put(tree(child, depth + 1));
        }
        if (children.length() > 0) out.put("children", children);
        return out;
    }
}
