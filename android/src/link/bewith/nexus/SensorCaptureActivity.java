package link.bewith.nexus;

import android.Manifest;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.ImageFormat;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.media.Image;
import android.media.ImageReader;
import android.media.MediaRecorder;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;
import android.util.Size;
import android.content.Intent;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * 手机传感器（R141）的一次采集：本人在通知上按“放行一次并采集”或在收件箱里放行后打开。
 * 只做这一次：按需申请权限，采集期间开前台服务显示通知，拍一张照（Camera2，后置，单拍）、
 * 录一段有上限的音（MediaRecorder）或定位一次（LocationManager；没有打包 Google Play 服务，不用 FusedLocation），
 * 交回核心后删掉临时文件并关闭页面。没有预览、连拍、持续录音或后台持续定位。
 */
public final class SensorCaptureActivity extends Activity {
    static final String TAG = "NexusSensor";
    static final String EXTRA_PROFILE = "profile";
    static final String EXTRA_NODE = "node";
    static final String EXTRA_ID = "id";
    static final String EXTRA_JOB = "job";
    private static final int REQ_PERMISSION = 41;
    private static final long JOB_WAIT_MS = 15_000L;
    private static final long LOCATION_TIMEOUT_MS = 30_000L;
    private static final int MAX_BYTES = 900 * 1024;

    private final Handler main = new Handler(Looper.getMainLooper());
    private String dataDir;
    private TextView status;
    private JSONObject job;
    private boolean busy;
    private boolean done;
    private File tempFile;
    private MediaRecorder recorder;
    private long recordStarted;
    private int recordMax;
    private CameraDevice camera;
    private ImageReader reader;
    private HandlerThread cameraThread;
    private LocationListener legacyListener;

    @Override
    protected void onCreate(Bundle state) {
        NexusTheme.apply(this);
        super.onCreate(state);
        setTitle("手机传感器");
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(20 * getResources().getDisplayMetrics().density);
        box.setPadding(pad, pad, pad, pad);
        status = new TextView(this);
        status.setTextSize(18);
        status.setContentDescription("sensor_capture_status");
        status.setText("正在放行这一次采集…");
        box.addView(status);
        TextView note = new TextView(this);
        note.setText("只采集这一次，结果只交给发起的 agent，手机不留副本。");
        box.addView(note);
        setContentView(box);
        java.io.File dir = NexusVpnService.runningProfileDirectory(getIntent().getStringExtra(EXTRA_PROFILE));
        if (dir == null) {
            status.setText("Nexus 没有在运行这个网络，不能采集");
            main.postDelayed(new Runnable() { @Override public void run() { finish(); } }, 2000);
            return;
        }
        dataDir = dir.getAbsolutePath();
        handle(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (dataDir != null) handle(intent);
    }

    private void handle(Intent intent) {
        String raw = intent.getStringExtra(EXTRA_JOB);
        if (raw != null) {
            try {
                begin(new JSONObject(raw));
            } catch (JSONException e) {
                Log.w(TAG, "采集任务格式不对", e);
            }
            return;
        }
        final String node = intent.getStringExtra(EXTRA_NODE);
        final String id = intent.getStringExtra(EXTRA_ID);
        if (node == null || id == null) return;
        new Thread(new Runnable() {
            @Override public void run() { decideAndWait(node, id); }
        }, "nexus-sensor-decide").start();
    }

    /** 本人在通知上按了“放行一次并采集”：先单次放行，再等核心交来任务（通知轮询也可能先取走，由 onNewIntent 交来）。 */
    private void decideAndWait(String node, String id) {
        String raw = NexusCore.nativeApprovalDecide(dataDir, node, id, "once", 0, "");
        try {
            JSONObject v = new JSONObject(raw);
            if (!v.optBoolean("ok")) {
                showAndClose("没能放行：" + v.optString("error", raw));
                return;
            }
        } catch (JSONException e) {
            showAndClose("没能放行：" + raw);
            return;
        }
        long until = SystemClock.elapsedRealtime() + JOB_WAIT_MS;
        while (SystemClock.elapsedRealtime() < until) {
            synchronized (this) {
                if (busy) return;
            }
            try {
                JSONObject v = new JSONObject(NexusCore.nativeSensorHostPoll(dataDir, PhoneSensors.available(this)));
                JSONArray jobs = v.optJSONArray("jobs");
                if (jobs != null && jobs.length() > 0) {
                    final JSONObject next = jobs.getJSONObject(0);
                    main.post(new Runnable() { @Override public void run() { begin(next); } });
                    return;
                }
            } catch (JSONException e) {
                Log.w(TAG, "取采集任务失败", e);
            }
            SystemClock.sleep(500);
        }
        showAndClose("放行后没有等到采集任务（可能已被取消或超时）");
    }

    private void showAndClose(final String text) {
        main.post(new Runnable() {
            @Override public void run() {
                if (busy) return;
                status.setText(text);
                main.postDelayed(new Runnable() { @Override public void run() { finish(); } }, 2500);
            }
        });
    }

    private synchronized void begin(JSONObject next) {
        if (busy) return;
        busy = true;
        job = next;
        String kind = job.optString("kind");
        status.setText("正在为 agent " + job.optString("agent") + " " + PhoneSensors.verb(kind) + "…");
        String[] perms = permissionsFor(kind);
        for (String p : perms) {
            if (checkSelfPermission(p) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(perms, REQ_PERMISSION);
                return;
            }
        }
        start();
    }

    private static String[] permissionsFor(String kind) {
        if ("photo".equals(kind)) return new String[] { Manifest.permission.CAMERA };
        if ("audio".equals(kind)) return new String[] { Manifest.permission.RECORD_AUDIO };
        return new String[] { Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION };
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        if (code != REQ_PERMISSION || job == null) return;
        boolean any = false;
        for (int r : results) {
            if (r == PackageManager.PERMISSION_GRANTED) any = true;
        }
        if (any) {
            start();
        } else {
            fail("本人没有授予" + ("photo".equals(job.optString("kind")) ? "相机" : "audio".equals(job.optString("kind")) ? "麦克风" : "定位") + "权限");
        }
    }

    private void start() {
        String kind = job.optString("kind");
        try {
            PhoneSensorService.start(this, kind, job.optString("agent"));
        } catch (RuntimeException e) {
            fail("系统不允许显示采集通知：" + e.getMessage());
            return;
        }
        if ("photo".equals(kind)) {
            takePhoto();
        } else if ("audio".equals(kind)) {
            recordAudio(Math.max(1000, Math.min(30_000, job.optInt("maxMs", 10_000))));
        } else {
            locate();
        }
    }

    // ---------------------------------------------------------------- 拍照（Camera2 单拍）

    private void takePhoto() {
        CameraManager cm = getSystemService(CameraManager.class);
        try {
            String chosen = null;
            for (String cid : cm.getCameraIdList()) {
                Integer facing = cm.getCameraCharacteristics(cid).get(CameraCharacteristics.LENS_FACING);
                if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                    chosen = cid;
                    break;
                }
                if (chosen == null) chosen = cid;
            }
            if (chosen == null) {
                fail("这台手机没有可用的摄像头");
                return;
            }
            StreamConfigurationMap map = cm.getCameraCharacteristics(chosen).get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            Size size = new Size(640, 480);
            if (map != null && map.getOutputSizes(ImageFormat.JPEG) != null) {
                Size best = null;
                for (Size s : map.getOutputSizes(ImageFormat.JPEG)) {
                    if (s.getWidth() > 1600 || s.getHeight() > 1600) continue;
                    if (best == null || s.getWidth() * s.getHeight() > best.getWidth() * best.getHeight()) best = s;
                }
                if (best != null) size = best;
            }
            cameraThread = new HandlerThread("nexus-sensor-camera");
            cameraThread.start();
            final Handler handler = new Handler(cameraThread.getLooper());
            reader = ImageReader.newInstance(size.getWidth(), size.getHeight(), ImageFormat.JPEG, 1);
            reader.setOnImageAvailableListener(new ImageReader.OnImageAvailableListener() {
                @Override public void onImageAvailable(ImageReader r) {
                    Image image = r.acquireLatestImage();
                    if (image == null) return;
                    ByteBuffer buf = image.getPlanes()[0].getBuffer();
                    byte[] bytes = new byte[buf.remaining()];
                    buf.get(bytes);
                    image.close();
                    deliverPhoto(bytes);
                }
            }, handler);
            cm.openCamera(chosen, new CameraDevice.StateCallback() {
                @Override public void onOpened(CameraDevice device) {
                    camera = device;
                    try {
                        device.createCaptureSession(Arrays.asList(reader.getSurface()), new CameraCaptureSession.StateCallback() {
                            @Override public void onConfigured(CameraCaptureSession session) {
                                try {
                                    CaptureRequest.Builder b = device.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE);
                                    b.addTarget(reader.getSurface());
                                    b.set(CaptureRequest.CONTROL_MODE, CaptureRequest.CONTROL_MODE_AUTO);
                                    session.capture(b.build(), null, handler);
                                } catch (CameraAccessException | IllegalStateException e) {
                                    fail("拍照失败：" + e.getMessage());
                                }
                            }

                            @Override public void onConfigureFailed(CameraCaptureSession session) {
                                fail("摄像头配置失败");
                            }
                        }, handler);
                    } catch (CameraAccessException | IllegalStateException e) {
                        fail("拍照失败：" + e.getMessage());
                    }
                }

                @Override public void onDisconnected(CameraDevice device) {
                    device.close();
                    fail("摄像头被别的应用占用");
                }

                @Override public void onError(CameraDevice device, int error) {
                    device.close();
                    fail("摄像头出错（" + error + "）");
                }
            }, handler);
        } catch (CameraAccessException | SecurityException | IllegalArgumentException e) {
            fail("打不开摄像头：" + e.getMessage());
        }
    }

    private void deliverPhoto(byte[] jpeg) {
        try {
            byte[] out = jpeg;
            if (out.length > MAX_BYTES) {
                Bitmap bitmap = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.length);
                if (bitmap == null) {
                    fail("照片解码失败");
                    return;
                }
                int quality = 80;
                float scale = 1f;
                do {
                    Bitmap scaled = scale < 1f ? Bitmap.createScaledBitmap(bitmap,
                        Math.max(1, Math.round(bitmap.getWidth() * scale)), Math.max(1, Math.round(bitmap.getHeight() * scale)), true) : bitmap;
                    ByteArrayOutputStream stream = new ByteArrayOutputStream();
                    scaled.compress(Bitmap.CompressFormat.JPEG, quality, stream);
                    out = stream.toByteArray();
                    scale *= 0.75f;
                    quality = Math.max(50, quality - 10);
                } while (out.length > MAX_BYTES && scale > 0.1f);
            }
            tempFile = new File(getCacheDir(), "sensor-" + job.optString("id") + ".jpg");
            FileOutputStream file = new FileOutputStream(tempFile);
            try {
                file.write(out);
            } finally {
                file.close();
            }
            JSONObject r = new JSONObject();
            r.put("kind", "photo");
            r.put("mime", "image/jpeg");
            r.put("file", tempFile.getAbsolutePath());
            finishWith(r);
        } catch (IOException | JSONException e) {
            fail("保存照片失败：" + e.getMessage());
        }
    }

    // ---------------------------------------------------------------- 短录音（MediaRecorder，有上限）

    private final Runnable stopAudio = new Runnable() {
        @Override public void run() {
            MediaRecorder r = recorder;
            if (r == null) return;
            recorder = null;
            long elapsed = SystemClock.elapsedRealtime() - recordStarted;
            try {
                r.stop();
            } catch (RuntimeException e) {
                r.release();
                fail("录音失败：没有录到声音");
                return;
            }
            r.release();
            try {
                JSONObject out = new JSONObject();
                out.put("kind", "audio");
                out.put("mime", "audio/mp4");
                out.put("file", tempFile.getAbsolutePath());
                out.put("duration_ms", Math.min(elapsed, (long) recordMax));
                finishWith(out);
            } catch (JSONException e) {
                fail("录音结果格式不对");
            }
        }
    };

    @SuppressWarnings("deprecation")
    private void recordAudio(int maxMs) {
        recordMax = maxMs;
        tempFile = new File(getCacheDir(), "sensor-" + job.optString("id") + ".m4a");
        MediaRecorder r = Build.VERSION.SDK_INT >= 31 ? new MediaRecorder(this) : new MediaRecorder();
        try {
            r.setAudioSource(MediaRecorder.AudioSource.MIC);
            r.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4);
            r.setAudioEncoder(MediaRecorder.AudioEncoder.AAC);
            r.setAudioEncodingBitRate(32_000);
            r.setAudioSamplingRate(16_000);
            r.setMaxDuration(maxMs);
            r.setOutputFile(tempFile.getAbsolutePath());
            r.setOnInfoListener(new MediaRecorder.OnInfoListener() {
                @Override public void onInfo(MediaRecorder mr, int what, int extra) {
                    if (what == MediaRecorder.MEDIA_RECORDER_INFO_MAX_DURATION_REACHED) main.post(stopAudio);
                }
            });
            r.prepare();
            r.start();
        } catch (IOException | RuntimeException e) {
            r.release();
            fail("打不开麦克风：" + e.getMessage());
            return;
        }
        recorder = r;
        recordStarted = SystemClock.elapsedRealtime();
        main.postDelayed(stopAudio, maxMs);
    }

    // ---------------------------------------------------------------- 单次定位（LocationManager）

    private final Runnable locationTimeout = new Runnable() {
        @Override public void run() { onLocation(null); }
    };

    @SuppressWarnings("deprecation")
    private void locate() {
        LocationManager lm = getSystemService(LocationManager.class);
        String provider = null;
        if (lm.isProviderEnabled(LocationManager.GPS_PROVIDER)) {
            provider = LocationManager.GPS_PROVIDER;
        } else if (lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER)) {
            provider = LocationManager.NETWORK_PROVIDER;
        }
        if (provider == null) {
            fail("手机的定位服务已关闭");
            return;
        }
        main.postDelayed(locationTimeout, LOCATION_TIMEOUT_MS);
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                lm.getCurrentLocation(provider, null, getMainExecutor(), new java.util.function.Consumer<Location>() {
                    @Override public void accept(Location location) { onLocation(location); }
                });
            } else {
                legacyListener = new LocationListener() {
                    @Override public void onLocationChanged(Location location) { onLocation(location); }
                    @Override public void onStatusChanged(String p, int s, Bundle extras) {}
                    @Override public void onProviderEnabled(String p) {}
                    @Override public void onProviderDisabled(String p) {}
                };
                lm.requestSingleUpdate(provider, legacyListener, Looper.getMainLooper());
            }
        } catch (SecurityException | IllegalArgumentException e) {
            fail("不能定位：" + e.getMessage());
        }
    }

    private void onLocation(Location location) {
        main.removeCallbacks(locationTimeout);
        if (done) return;
        if (location == null) {
            fail("没能在 " + (LOCATION_TIMEOUT_MS / 1000) + " 秒内定位");
            return;
        }
        try {
            JSONObject out = new JSONObject();
            out.put("kind", "location");
            out.put("lat", location.getLatitude());
            out.put("lon", location.getLongitude());
            out.put("accuracy_m", location.hasAccuracy() ? (double) location.getAccuracy() : 0.0);
            out.put("timestamp_ms", location.getTime());
            finishWith(out);
        } catch (JSONException e) {
            fail("定位结果格式不对");
        }
    }

    // ---------------------------------------------------------------- 交回与收尾

    private void fail(String why) {
        try {
            finishWith(new JSONObject().put("error", why));
        } catch (JSONException e) {
            Log.w(TAG, why, e);
        }
    }

    /** 只交一次：交回核心（核心读完照片/录音文件即删），这里再删一次以防万一，然后关闭页面。 */
    private synchronized void finishWith(final JSONObject result) {
        if (done || job == null) return;
        done = true;
        final String id = job.optString("id");
        final File file = tempFile;
        final String dir = dataDir;
        new Thread(new Runnable() {
            @Override public void run() {
                String raw = NexusCore.nativeSensorHostFulfil(dir, id, result.toString());
                if (file != null && file.exists() && !file.delete()) Log.w(TAG, "临时文件没能删除");
                String text;
                try {
                    JSONObject v = new JSONObject(raw);
                    text = v.optBoolean("ok")
                        ? (result.has("error") ? "没能采集：" + result.optString("error") : "已交给 agent " + job.optString("agent"))
                        : "没能交回：" + v.optString("error", raw);
                } catch (JSONException e) {
                    text = "没能交回：" + raw;
                }
                final String shown = text;
                main.post(new Runnable() {
                    @Override public void run() {
                        release();
                        status.setText(shown);
                        main.postDelayed(new Runnable() { @Override public void run() { finish(); } }, 1500);
                    }
                });
            }
        }, "nexus-sensor-fulfil").start();
    }

    @SuppressWarnings("deprecation")
    private void release() {
        main.removeCallbacks(stopAudio);
        main.removeCallbacks(locationTimeout);
        if (recorder != null) {
            try {
                recorder.release();
            } catch (RuntimeException ignored) {
                // 已经释放过。
            }
            recorder = null;
        }
        if (camera != null) {
            camera.close();
            camera = null;
        }
        if (reader != null) {
            reader.close();
            reader = null;
        }
        if (cameraThread != null) {
            cameraThread.quitSafely();
            cameraThread = null;
        }
        if (legacyListener != null) {
            LocationManager lm = getSystemService(LocationManager.class);
            lm.removeUpdates(legacyListener);
            legacyListener = null;
        }
        PhoneSensorService.stop(this);
    }

    @Override
    protected void onDestroy() {
        if (busy && !done) fail("采集页被关闭，这次采集取消");
        release();
        super.onDestroy();
    }
}
