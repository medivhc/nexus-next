package link.bewith.nexus;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.view.View;
import android.widget.Button;

/**
 * 手机传感器（R141）：「安全」里的入口，以及告诉核心这台手机现在能采集哪些项。
 * 设置页本身是共享管理页的「手机传感器」（#sensors）；这里只负责打开它。
 */
final class PhoneSensors {
    private PhoneSensors() {}

    /** 「安全」页上的入口：打开管理页的手机传感器设置（逐项开关、对哪些 agent 开放）。 */
    static View entry(final Activity owner) {
        Button button = new Button(owner);
        button.setAllCaps(false);
        button.setText("手机传感器（agent 按次借用）");
        button.setContentDescription("phone_sensors_entry");
        button.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View view) {
                owner.startActivity(new Intent(owner, ManagementActivity.class)
                    .putExtra(ManagementActivity.EXTRA_SECTION, "sensors"));
            }
        });
        return button;
    }

    /** 这台手机有哪些硬件：photo、audio、location（逗号分隔）。权限在采集时按需申请，这里不看权限。 */
    static String available(Context context) {
        PackageManager pm = context.getPackageManager();
        StringBuilder out = new StringBuilder();
        if (pm.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) out.append("photo,");
        if (pm.hasSystemFeature(PackageManager.FEATURE_MICROPHONE)) out.append("audio,");
        if (pm.hasSystemFeature(PackageManager.FEATURE_LOCATION)) out.append("location,");
        return out.toString();
    }

    /** 项名对应的动作，用在前台通知和采集页上。 */
    static String verb(String kind) {
        if ("photo".equals(kind)) return "拍照（一张）";
        if ("audio".equals(kind)) return "录音";
        return "定位（一次）";
    }
}
