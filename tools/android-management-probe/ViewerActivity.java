package link.bewith.nexus.management.probe;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/** The fixture is an ordinary Android HTTP handler whose UID is included in the VPN. */
public final class ViewerActivity extends Activity {
    private static final String TAG = "NexusManagementE2E";
    private static final String SERVICE = "http://web.home.internal";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Uri link = getIntent().getData();
        if (!Intent.ACTION_VIEW.equals(getIntent().getAction()) || link == null
                || !(SERVICE.equals(link.toString()) || (SERVICE + "/").equals(link.toString()))) {
            finish();
            return;
        }
        final TextView text = new TextView(this);
        text.setText("正在连接测试服务");
        setContentView(text);
        new Thread(new Runnable() {
            @Override
            public void run() {
                fetch(text);
            }
        }).start();
    }

    private void fetch(final TextView text) {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(SERVICE + "/").openConnection(Proxy.NO_PROXY);
            connection.setConnectTimeout(15000);
            connection.setReadTimeout(15000);
            connection.setInstanceFollowRedirects(false);
            connection.setRequestProperty("User-Agent", "nexus-management-e2e-viewer");
            int status = connection.getResponseCode();
            if (status != 200) {
                Log.i(TAG, "viewer status=" + status);
                return;
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                    connection.getInputStream(), StandardCharsets.US_ASCII))) {
                final String proof = reader.readLine();
                if (proof == null || !proof.matches("nexus-management-[a-f0-9]{16}")) {
                    Log.i(TAG, "viewer proof was not a test token");
                    return;
                }
                Log.i(TAG, "viewer status=200 proof=" + proof);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        text.setText(proof);
                    }
                });
            }
        } catch (Exception error) {
            Log.i(TAG, "viewer error=" + error.getClass().getSimpleName());
        } finally {
            if (connection != null) connection.disconnect();
        }
    }
}
