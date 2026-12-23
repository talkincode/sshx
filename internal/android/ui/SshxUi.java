import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.UiAutomation;
import android.graphics.Rect;
import android.os.*;
import android.view.InputDevice;
import android.view.MotionEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import org.json.JSONArray;
import org.json.JSONObject;

// One request per adb shell. Keep the complete accessibility tree on the device
// unless the caller explicitly requests a dump.
public final class SshxUi {
    private final UiAutomation ui;
    private final JSONObject req;
    private final String action, pkg, state;
    private int visited, matches, chars;
    private boolean incomplete;
    private AccessibilityNodeInfo target;
    private final JSONArray nodes = new JSONArray();

    private SshxUi(UiAutomation ui, JSONObject req) throws Exception {
        this.ui = ui;
        this.req = req;
        action = req.getString("action");
        pkg = req.optString("package");
        state = req.optString("state", "present");
    }

    private static String str(CharSequence s) {
        return s == null ? "" : s.toString();
    }

    private static Rect bounds(AccessibilityNodeInfo n) {
        Rect r = new Rect();
        n.getBoundsInScreen(r);
        return r;
    }

    private static JSONArray box(Rect r) {
        return new JSONArray().put(r.left).put(r.top).put(r.right).put(r.bottom);
    }

    private boolean matches(AccessibilityNodeInfo n) {
        if (!n.isVisibleToUser()) return false;
        if (req.has("id")) {
            String id = req.optString("id"), actual = str(n.getViewIdResourceName());
            if (!actual.equals(id) && !actual.endsWith(":id/" + id)) return false;
        }
        if (req.has("class") && !req.optString("class").equals(str(n.getClassName()))) return false;
        if (req.has("text") && (n.isPassword() || !req.optString("text").equals(str(n.getText())))) return false;
        if (req.has("desc") && (n.isPassword() || !req.optString("desc").equals(str(n.getContentDescription())))) return false;
        if (action.equals("input") && !req.has("id") && !req.has("desc") && !req.has("class")) {
            return n.isFocused() && n.isEditable();
        }
        switch (state) {
            case "enabled": return n.isEnabled();
            case "disabled": return !n.isEnabled();
            case "focused": return n.isFocused();
            case "checked": return n.isCheckable() && n.isChecked();
            case "unchecked": return n.isCheckable() && !n.isChecked();
            case "selected": return n.isSelected();
            default: return true;
        }
    }

    private void visit(AccessibilityNodeInfo n, int parent, int depth) throws Exception {
        if (visited >= 4096 || depth > 96) {
            incomplete = true;
            return;
        }
        int index = visited++;
        if (action.equals("ui")) {
            String text = n.isPassword() ? "" : str(n.getText());
            String desc = n.isPassword() ? "" : str(n.getContentDescription());
            chars += text.length() + desc.length();
            if (chars > 512 * 1024) {
                incomplete = true;
                return;
            }
            nodes.put(new JSONObject().put("index", index).put("parent", parent).put("depth", depth)
                .put("class", str(n.getClassName())).put("package", str(n.getPackageName()))
                .put("resource_id", str(n.getViewIdResourceName())).put("bounds", box(bounds(n)))
                .put("text", text).put("description", desc).put("password", n.isPassword())
                .put("visible", n.isVisibleToUser()).put("editable", n.isEditable())
                .put("enabled", n.isEnabled()).put("focused", n.isFocused())
                .put("clickable", n.isClickable()).put("scrollable", n.isScrollable())
                .put("checkable", n.isCheckable()).put("checked", n.isChecked()).put("selected", n.isSelected()));
        } else if (matches(n)) {
            matches++;
            target = n;
        }
        for (int i = 0; i < n.getChildCount() && !incomplete; i++) {
            AccessibilityNodeInfo child = n.getChild(i);
            if (child == null) incomplete = true;
            else visit(child, index, depth + 1);
        }
        if (n != target) n.recycle();
    }

    private boolean touch(long start, int type, float x, float y) {
        MotionEvent event = MotionEvent.obtain(start, SystemClock.uptimeMillis(), type, x, y, 0);
        event.setSource(InputDevice.SOURCE_TOUCHSCREEN);
        try {
            return ui.injectInputEvent(event, true);
        } finally {
            event.recycle();
        }
    }

    private String gesture(Rect r, JSONObject out) throws Exception {
        int x = r.centerX(), y = r.centerY(), endX = x, endY = y;
        int dx = r.width() / 4, dy = r.height() / 4;
        switch (req.optString("direction")) {
            case "up": y += dy; endY -= dy; break;
            case "down": y -= dy; endY += dy; break;
            case "left": x += dx; endX -= dx; break;
            case "right": x -= dx; endX += dx; break;
            default:
                JSONArray points = req.getJSONArray("points");
                x = points.getInt(0);
                y = points.getInt(1);
                endX = points.length() == 4 ? points.getInt(2) : x;
                endY = points.length() == 4 ? points.getInt(3) : y;
        }
        if (!r.contains(x, y) || !r.contains(endX, endY)) return "out_of_bounds";
        out.put("points", new JSONArray().put(x).put(y).put(endX).put(endY));
        long start = SystemClock.uptimeMillis();
        if (!touch(start, MotionEvent.ACTION_DOWN, x, y)) return "rejected";
        boolean up = false;
        try {
            int duration = req.optInt("duration_ms", 0);
            while (SystemClock.uptimeMillis() - start < duration) {
                SystemClock.sleep(12);
                float t = Math.min(1f, (SystemClock.uptimeMillis() - start) / (float) duration);
                if (!touch(start, MotionEvent.ACTION_MOVE, x + (endX-x)*t, y + (endY-y)*t)) return "rejected";
            }
            up = touch(start, MotionEvent.ACTION_UP, endX, endY);
            return up ? "" : "rejected";
        } finally {
            if (!up) touch(start, MotionEvent.ACTION_CANCEL, endX, endY);
        }
    }

    private String activate(JSONObject out) throws Exception {
        if (matches == 0) return "no_match";
        if (matches > 1) return "ambiguous";
        AccessibilityNodeInfo n = target;
        if (!n.isEnabled()) return "disabled";
        if (action.equals("input")) {
            if (n.isPassword()) return "protected_field";
            if (!n.isEditable()) return "not_editable";
            Bundle args = new Bundle();
            args.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, req.getString("value"));
            out.put("bounds", box(bounds(n)));
            return n.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args) ? "" : "rejected";
        }
        for (int i = 0; n != null && i <= 96; i++, n = n.getParent()) {
            if (!n.isEnabled()) return "disabled";
            if (n.isClickable()) {
                out.put("bounds", box(bounds(n)));
                return n.performAction(AccessibilityNodeInfo.ACTION_CLICK) ? "" : "rejected";
            }
        }
        return "not_clickable";
    }

    private JSONObject run() throws Exception {
        boolean wait = action.equals("wait");
        long deadline = SystemClock.uptimeMillis() + req.optInt("timeout_ms", 2000);
        int attempts = 0;
        JSONObject out = new JSONObject();
        do {
            attempts++;
            if (Build.VERSION.SDK_INT >= 33) ui.clearCache();
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            if (root != null) {
                if (!pkg.isEmpty() && !pkg.equals(str(root.getPackageName()))) {
                    root.recycle();
                    if (!wait) return out.put("error", "wrong_package");
                } else {
                    if (wait && !pkg.isEmpty() && !req.has("id") && !req.has("text")
                            && !req.has("class") && !req.has("desc")) {
                        return out.put("attempts", attempts).put("matches", 1).put("state", state);
                    }
                    if (action.equals("swipe") || req.has("points")) {
                        return out.put("error", gesture(bounds(root), out));
                    }
                    visited = matches = 0;
                    incomplete = false;
                    target = null;
                    visit(root, -1, 0);
                    if (!incomplete) {
                        if (action.equals("ui")) return out.put("nodes", nodes);
                        if (!wait) return out.put("error", activate(out));
                        if ((matches == 0) == state.equals("gone")) {
                            return out.put("attempts", attempts).put("matches", matches).put("state", state);
                        }
                    } else if (!wait) return out.put("error", "incomplete");
                    if (target != null) target.recycle();
                }
            }
            long remaining = deadline - SystemClock.uptimeMillis();
            if (remaining <= 0) break;
            // Whitespace is legal before JSON. Flush periodically so a closed
            // adb transport releases the automation connection even on long waits.
            long until = Math.min(deadline, SystemClock.uptimeMillis() + req.optInt("interval_ms", 100));
            do {
                System.out.print(" ");
                if (System.out.checkError()) return out.put("error", "canceled");
                SystemClock.sleep(Math.min(250, Math.max(0, until - SystemClock.uptimeMillis())));
            } while (SystemClock.uptimeMillis() < until);
        } while (true);
        return out.put("error", wait ? "timeout" : "no_window");
    }

    // app_process has shell identity. The framework's shell automation
    // connection and lifecycle entry points are absent from the SDK stubs.
    private static JSONObject execute(JSONObject req) throws Exception {
        Looper.prepareMainLooper();
        HandlerThread thread = new HandlerThread("sshx-ui");
        thread.start();
        try {
            Class<?> type = Class.forName("android.app.IUiAutomationConnection");
            Object conn = Class.forName("android.app.UiAutomationConnection").getConstructor().newInstance();
            UiAutomation ui = UiAutomation.class.getConstructor(Looper.class, type).newInstance(thread.getLooper(), conn);
            UiAutomation.class.getMethod("connect", int.class).invoke(ui, UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES);
            try {
                AccessibilityServiceInfo info = ui.getServiceInfo();
                info.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS;
                // Poll fresh snapshots. Avoid subscribing to unrelated events
                // on releases where we can explicitly invalidate the cache.
                if (Build.VERSION.SDK_INT >= 33) info.eventTypes = 0;
                ui.setServiceInfo(info);
                return new SshxUi(ui, req).run();
            } finally {
                UiAutomation.class.getMethod("disconnect").invoke(ui);
            }
        } finally {
            thread.quit();
        }
    }

    public static void main(String[] args) {
        try {
            String line = new BufferedReader(new InputStreamReader(System.in, "UTF-8")).readLine();
            System.out.println(execute(new JSONObject(line)).put("version", 1));
        } catch (Throwable failure) {
            System.out.println("{\"version\":1,\"error\":\"automation_failed\"}");
        }
        // Returning to app_process can tear down Binder while accessibility
        // callbacks are still draining. Exit the VM after disconnect instead.
        System.out.flush();
        System.exit(0);
    }
}
