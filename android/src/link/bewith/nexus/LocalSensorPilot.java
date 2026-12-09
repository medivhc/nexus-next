package link.bewith.nexus;

import android.app.Activity;
import android.app.Dialog;
import android.app.KeyguardManager;
import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.Locale;

/** M6 local-only pilot. No service, runtime grant, persistence, or network bridge. */
final class LocalSensorPilot {
    private LocalSensorPilot() {}

    static View entry(final Activity owner) {
        Button button = new Button(owner);
        button.setAllCaps(false);
        button.setText("本机传感器试验");
        button.setContentDescription("local_sensor_pilot");
        button.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View view) {
                if (!owner.isFinishing() && !owner.isDestroyed()) new SampleDialog(owner).show();
            }
        });
        return button;
    }

    private static final class SampleDialog extends Dialog {
        private static final long SAMPLE_MS = 15_000L;
        private static final long DISPLAY_INTERVAL_MS = 250L;
        private final Activity owner;
        private final SensorManager manager;
        private final Sensor sensor;
        private final KeyguardManager keyguard;
        private final PowerManager power;
        private final Handler handler = new Handler(Looper.getMainLooper());
        private TextView status;
        private TextView values;
        private Button start;
        private Button stop;
        private Run active;

        SampleDialog(Activity owner) {
            super(owner);
            this.owner = owner;
            manager = owner.getSystemService(SensorManager.class);
            sensor = manager == null ? null : manager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
            keyguard = owner.getSystemService(KeyguardManager.class);
            power = owner.getSystemService(PowerManager.class);
        }

        @Override protected void onCreate(Bundle state) {
            super.onCreate(state);
            setTitle("本机加速度计");
            LinearLayout box = new LinearLayout(owner);
            box.setOrientation(LinearLayout.VERTICAL);
            int pad = Math.round(16 * owner.getResources().getDisplayMetrics().density);
            box.setPadding(pad, pad, pad, pad);
            TextView explanation = new TextView(owner);
            explanation.setText("只在此窗口显示加速度，不记录、不上传。每次须手动开始；离开窗口立即停止并清除。");
            box.addView(explanation);
            status = new TextView(owner);
            status.setContentDescription("local_sensor_status");
            status.setText(sensor == null ? "此设备没有可用的加速度计" : "未采样");
            box.addView(status);
            values = new TextView(owner);
            values.setContentDescription("local_sensor_values");
            values.setVisibility(View.GONE);
            box.addView(values);
            start = button(box, "开始采样（最多 15 秒）", "local_sensor_start", new View.OnClickListener() {
                @Override public void onClick(View view) { begin(); }
            });
            stop = button(box, "停止并清除", "local_sensor_stop", new View.OnClickListener() {
                @Override public void onClick(View view) { clear("已停止，采样值已清除"); }
            });
            start.setEnabled(sensor != null);
            stop.setEnabled(false);
            button(box, "关闭", "local_sensor_close", new View.OnClickListener() {
                @Override public void onClick(View view) { dismiss(); }
            });
            setContentView(box);
        }

        private Button button(LinearLayout box, String text, String id, View.OnClickListener listener) {
            Button button = new Button(owner);
            button.setAllCaps(false);
            button.setText(text);
            button.setContentDescription(id);
            button.setOnClickListener(listener);
            box.addView(button, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
            return button;
        }

        private boolean canSample() {
            Window window = getWindow();
            return !owner.isFinishing() && !owner.isDestroyed() && isShowing()
                && window != null && window.getDecorView().hasWindowFocus()
                && keyguard != null && !keyguard.isDeviceLocked() && power != null && power.isInteractive();
        }

        private void begin() {
            if (active != null || sensor == null || !canSample()) return;
            Run run = new Run(SystemClock.elapsedRealtime() + SAMPLE_MS);
            active = run;
            try {
                if (!manager.registerListener(run, sensor, SensorManager.SENSOR_DELAY_UI, handler)) {
                    clear("加速度计不可用，未采样");
                    return;
                }
            } catch (RuntimeException unavailable) {
                clear("加速度计不可用，未采样");
                return;
            }
            status.setText("正在采样（仅本机）");
            start.setEnabled(false);
            stop.setEnabled(true);
            handler.postDelayed(run.expire, SAMPLE_MS);
        }

        private void clear(String reason) {
            Run run = active;
            if (run == null) return;
            // Invalidate delivery before unregistering, including already queued callbacks.
            active = null;
            handler.removeCallbacks(run.expire);
            try {
                manager.unregisterListener(run);
            } finally {
                values.setText("");
                values.setVisibility(View.GONE);
                status.setText(reason);
                start.setEnabled(sensor != null);
                stop.setEnabled(false);
            }
        }

        @Override public void onWindowFocusChanged(boolean focused) {
            super.onWindowFocusChanged(focused);
            if (!focused) clear("已离开窗口，采样已停止并清除");
        }

        @Override protected void onStop() {
            clear("采样已停止并清除");
            super.onStop();
        }

        @Override public void dismiss() {
            clear("采样已停止并清除");
            super.dismiss();
        }

        private final class Run implements SensorEventListener {
            private final long deadline;
            private long lastDisplay = -DISPLAY_INTERVAL_MS;
            private final Runnable expire = new Runnable() {
                @Override public void run() {
                    if (active == Run.this) clear("采样超时，采样值已清除");
                }
            };

            Run(long deadline) { this.deadline = deadline; }

            @Override public void onSensorChanged(SensorEvent event) {
                if (active != this) return;
                long now = SystemClock.elapsedRealtime();
                if (now >= deadline) {
                    clear("采样超时，采样值已清除");
                    return;
                }
                if (!canSample()) {
                    clear("已离开窗口，采样已停止并清除");
                    return;
                }
                if (event.sensor.getType() != Sensor.TYPE_ACCELEROMETER
                        || event.values.length < 3 || now - lastDisplay < DISPLAY_INTERVAL_MS) return;
                lastDisplay = now;
                values.setText(String.format(Locale.ROOT, "X %.2f · Y %.2f · Z %.2f m/s²",
                    event.values[0], event.values[1], event.values[2]));
                values.setVisibility(View.VISIBLE);
            }

            @Override public void onAccuracyChanged(Sensor ignored, int accuracy) { }
        }
    }
}
