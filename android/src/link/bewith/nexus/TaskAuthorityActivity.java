package link.bewith.nexus;

import android.app.Activity;
import android.os.Bundle;
import android.graphics.Typeface;
import android.view.View;
import android.widget.*;
import org.json.JSONArray;
import org.json.JSONObject;

/** Owner-only native foreground UI. No Intent extras, JS bridge, or remote caller.
 * Echo is the only supported capability in this slice. */
public final class TaskAuthorityActivity extends Activity {
    static { System.loadLibrary("nexus_android"); }
    private static native long openScreen();
    private static native void retireScreen(long screen);
    private static native long beginPreview(long screen);
    private static native String loadPreview(long screen,long op,String intent,String authority,String target,String input,long ttl);
    private static native String listTasks(long screen);
    private static native void dismissPreview(long screen,long op);
    private static native boolean approvePreview(long screen,long op);

    private long screen,op;
    private EditText authority,target,input,ttl;
    private LinearLayout records;
    private TextView notice,details;
    private Button confirm,dismiss;
    private boolean visible;
    private final java.util.concurrent.ExecutorService reads=java.util.concurrent.Executors.newSingleThreadExecutor();

    private TextView text(LinearLayout into,String value) {
        TextView view=new TextView(this); view.setText(value); view.setPadding(8,8,8,8); into.addView(view); return view;
    }
    private EditText field(LinearLayout into,String hint,String value) {
        EditText e=new EditText(this); e.setHint(hint); e.setText(value); e.setSingleLine(true); into.addView(e); return e;
    }
    private Button button(LinearLayout into,String title,final Runnable action) {
        Button b=new Button(this); b.setText(title); b.setAllCaps(false); b.setOnClickListener(new View.OnClickListener(){ @Override public void onClick(View v){action.run();} }); into.addView(b); return b;
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        ScrollView scroll=new ScrollView(this);
        LinearLayout col=new LinearLayout(this); col.setOrientation(LinearLayout.VERTICAL); col.setPadding(24,24,24,24);
        scroll.addView(col); setContentView(scroll);
        text(col,"任务（实验：仅 Echo）");
        text(col,"只有确认后才会向指定权威节点发送请求。回执不代表执行完成。");
        authority=field(col,"权威节点 ID（64 位十六进制）","");
        target=field(col,"执行节点 ID（64 位十六进制）","");
        input=field(col,"Echo 内容（UTF-8）","");
        ttl=field(col,"TTL（毫秒）","60000");
        authority.setContentDescription("task_authority_id"); target.setContentDescription("task_authority_target"); input.setContentDescription("task_authority_input"); ttl.setContentDescription("task_authority_ttl");
        button(col,"创建本地草稿并预览",new Runnable(){ @Override public void run(){
            try { request("",authority.getText().toString(),target.getText().toString(),input.getText().toString(),Long.parseLong(ttl.getText().toString())); }
            catch(NumberFormatException e) { notice.setText("TTL 无效"); }
        }}).setContentDescription("task_authority_draft");
        button(col,"刷新本地草稿与回执",new Runnable(){ @Override public void run(){refresh();} }).setContentDescription("task_authority_refresh");
        notice=text(col,"");
        details=text(col,""); details.setTypeface(Typeface.MONOSPACE); details.setTextIsSelectable(true);
        confirm=button(col,"确认发送此精确任务",new Runnable(){ @Override public void run(){
            if(!visible || op==0 || !confirm.isEnabled())return;
            confirm.setEnabled(false);
            boolean accepted=approvePreview(screen,op);
            clearPreview();
            notice.setText(accepted?"已启动发送；请刷新本地状态核对回执。不会自动重试。":"确认已失效或另有发送正在进行。请重新预览。");
            refresh();
        }});
        confirm.setContentDescription("task_authority_confirm");
        dismiss=button(col,"取消预览（保留草稿）",new Runnable(){ @Override public void run(){clearPreview();refresh();} });
        dismiss.setContentDescription("task_authority_dismiss");
        text(col,"本地任务记录");
        records=new LinearLayout(this); records.setOrientation(LinearLayout.VERTICAL); col.addView(records);
        clearPreview();
    }
    private void clearPreview(){
        if(screen!=0 && op!=0)dismissPreview(screen,op);
        op=0; details.setText(""); confirm.setEnabled(false); dismiss.setEnabled(false);
    }
    @Override protected void onResume(){
        super.onResume(); visible=true; screen=openScreen(); clearPreview(); refresh();
    }
    @Override protected void onPause(){
        visible=false; clearPreview(); if(screen!=0)retireScreen(screen); screen=0;
        records.removeAllViews(); super.onPause();
    }
    @Override protected void onDestroy(){ reads.shutdownNow(); super.onDestroy(); }
    private void request(final String id,final String a,final String t,final String value,final long millis){
        if(!visible||screen==0)return;
        clearPreview();
        final long s=screen,p=beginPreview(s);
        if(p==0){notice.setText("任务预览不可用");return;}
        op=p; dismiss.setEnabled(true); notice.setText("正在准备本地预览…");
        reads.execute(new Runnable(){ @Override public void run(){
            final String raw=loadPreview(s,p,id,a,t,value,millis);
            runOnUiThread(new Runnable(){ @Override public void run(){
                if(!visible||screen!=s||op!=p)return;
                try {
                    JSONObject view=new JSONObject(raw);
                    if(view.has("error"))throw new IllegalArgumentException();
                    String state=view.getString("state");
                    details.setText(raw); // full ASCII reversible native presentation, no truncation
                    confirm.setEnabled(state.equals("local_draft")||state.equals("unconfirmed_same_key_retry"));
                    notice.setText(state.equals("unconfirmed_same_key_retry")?"发送结果未确认；再次确认只会复用原任务键。":"请核对完整字段。");
                } catch(Exception e){clearPreview();notice.setText("无法预览任务");}
                refresh();
            }});
        }});
    }
    private void refresh(){
        if(!visible||screen==0)return;
        final long s=screen;
        reads.execute(new Runnable(){ @Override public void run(){
            final String raw=listTasks(s);
            runOnUiThread(new Runnable(){ @Override public void run(){
                if(!visible||screen!=s)return;
                records.removeAllViews();
                try {
                    JSONArray rows=new JSONArray(raw);
                    for(int i=0;i<rows.length();i++){
                        JSONObject item=rows.getJSONObject(i);
                        final String id=item.getString("intent_id");
                        button(records,id+"\n"+item.getString("state"),new Runnable(){ @Override public void run(){request(id,"","","",0);} }).setContentDescription("task_authority_record_"+id);
                    }
                }catch(Exception e){text(records,"当前节点未就绪，无法读取本地记录；稍后刷新。");}
            }});
        }});
    }
}
