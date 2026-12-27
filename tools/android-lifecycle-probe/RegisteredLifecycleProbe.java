package link.bewith.nexus;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.ResultReceiver;
import android.os.SystemClock;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Disposable instrumentation: observes production hooks, never dispatches downloads. */
public final class RegisteredLifecycleProbe extends Instrumentation {
    private static final RegisteredWorkspaceOwner OWNER = RegisteredWorkspaceOwner.PROCESS;
    private static void require(boolean ok) throws IOException {
        if (!ok) throw new IOException("lifecycle assertion");
    }
    @Override public void onCreate(Bundle args) { super.onCreate(args); start(); }
    private static Object field(Class<?> cls, String name, Object instance) throws Exception {
        Field f = cls.getDeclaredField(name); f.setAccessible(true); return f.get(instance);
    }
    private static NexusVpnService service() throws Exception {
        return (NexusVpnService) field(NexusVpnService.class, "runningCaptureService", null);
    }
    private static RegisteredWorkspaceLifecycle.Epoch epoch() throws Exception {
        synchronized (OWNER) {
            return (RegisteredWorkspaceLifecycle.Epoch) field(RegisteredWorkspaceOwner.class, "epoch", OWNER);
        }
    }
    private static Object ownerService() throws Exception {
        synchronized (OWNER) {
            return field(RegisteredWorkspaceOwner.class, "service", OWNER);
        }
    }
    private static boolean alive() throws Exception {
        Method m = NexusVpnService.class.getDeclaredMethod("nativeRuntimeAlive");
        m.setAccessible(true); return (Boolean)m.invoke(null);
    }
    private interface Condition { boolean ok() throws Exception; }
    private static void waitFor(Condition cond) throws Exception {
        long end = SystemClock.elapsedRealtime()+90000;
        while (SystemClock.elapsedRealtime()<end) {
            if (cond.ok()) return;
            SystemClock.sleep(200);
        }
        throw new IOException("lifecycle deadline");
    }
    private void startRuntime(final String profile) throws Exception {
        // MainActivity is singleTop; only initial creation auto-starts Automation.
        // NEW_TASK|CLEAR_TASK recreates the Activity, not the process or instrumentation.
        try (java.io.InputStream stream = new ParcelFileDescriptor.AutoCloseInputStream(
                getUiAutomation().executeShellCommand(
                    "am start -W -f 0x10008000 -n link.bewith.nexus/.Automation --es name lifecycle-fixture --es relay disabled --ez discovery false --es rendezvous disabled"))) {
            while (stream.read() != -1) { }
        }
        waitFor(new Condition() {
            @Override public boolean ok() throws Exception {
                return service()!=null && NexusVpnService.runningProfileDirectory(profile)!=null
                        && alive() && OWNER.isCurrent(epoch());
            }
        });
    }
    private void stopRuntime(Context ctx, final RegisteredWorkspaceLifecycle.Epoch old) throws Exception {
        ctx.startService(new Intent(ctx,NexusVpnService.class).setAction(NexusVpnService.ACTION_STOP));
        waitFor(new Condition() {
            @Override public boolean ok() throws Exception {
                return NexusVpnService.backupRuntimeStopped() && service()==null && !OWNER.isCurrent(old)
                        && ownerService()==null;
            }
        });
    }
    private void select(Context ctx, NetworkProfiles profiles, String from, String to) throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicInteger result = new AtomicInteger(-1);
        ResultReceiver callback = new ResultReceiver(null) {
            @Override protected void onReceiveResult(int code,Bundle data) {
                result.set(code); latch.countDown();
            }
        };
        Intent i = new Intent(ctx,NexusVpnService.class).setAction(NexusVpnService.ACTION_SELECT_NETWORK)
            .putExtra(NexusVpnService.EXTRA_EXPECTED_NETWORK,from)
            .putExtra(NexusVpnService.EXTRA_TARGET_NETWORK,to)
            .putExtra(NexusVpnService.EXTRA_SELECTION_CALLBACK,callback);
        ctx.startService(i);
        require(latch.await(30,TimeUnit.SECONDS) && result.get()==0
                && profiles.activeSelection().profile.id.equals(to));
        waitFor(new Condition() {
            @Override public boolean ok() throws Exception {
                return NexusVpnService.backupRuntimeStopped() && ownerService()==null;
            }
        });
    }
    @Override public void onStart() {
        Bundle b = new Bundle();
        String stage="initial";
        int code=Activity.RESULT_CANCELED;
        try {
            Context ctx=getTargetContext();
            require("link.bewith.nexus".equals(ctx.getPackageName()) && VpnService.prepare(ctx)==null);
            NetworkProfiles profiles=new NetworkProfiles(ctx.getFilesDir().toPath());
            NetworkProfiles.Selection a=profiles.activeSelection();
            require(a.profile.id.equals(NetworkProfiles.LEGACY));
            NetworkProfiles.Profile other=profiles.create("lifecycle-fixture-other","fixture-other");
            startRuntime(a.profile.id);
            NexusVpnService first=service();
            RegisteredWorkspaceLifecycle.Epoch e1=epoch();
            require(first!=null && OWNER.isCurrent(e1));
            b.putString("actual_runtime_owner","PASS");

            stage="restart-stop";
            stopRuntime(ctx,e1);
            stage="restart-start";
            startRuntime(a.profile.id);
            NexusVpnService second=service();
            RegisteredWorkspaceLifecycle.Epoch e2=epoch();
            require(second!=first && e2!=e1 && !OWNER.isCurrent(e1) && OWNER.isCurrent(e2));
            b.putString("restart_epoch","PASS");

            stage="away-stop";
            stopRuntime(ctx,e2);
            stage="away-select";
            select(ctx,profiles,a.profile.id,other.id);
            stage="away-start";
            startRuntime(other.id);
            NexusVpnService third=service();
            RegisteredWorkspaceLifecycle.Epoch e3=epoch();
            require(third!=second && e3!=e2 && OWNER.isCurrent(e3) && !OWNER.isCurrent(e2));
            stage="back-stop";
            stopRuntime(ctx,e3);
            stage="back-select";
            select(ctx,profiles,other.id,a.profile.id);
            stage="back-start";
            startRuntime(a.profile.id);
            NexusVpnService fourth=service();
            RegisteredWorkspaceLifecycle.Epoch e4=epoch();
            require(fourth!=third && e4!=e1 && e4!=e2 && e4!=e3 && OWNER.isCurrent(e4));
            b.putString("profile_aba","PASS");

            stage="stale-callback";
            // Explicitly simulate late callbacks on actual retired service instances.
            // Never rebind/synthesize the current runtime; its marker came from native start.
            OWNER.runtimeDetached(first); OWNER.serviceDestroyed(second);
            require(profiles.bindRegisteredRuntime(first,a)==null
                    && profiles.bindRegisteredRuntime(third,a)==null && OWNER.isCurrent(e4));
            b.putString("stale_owner_denial","PASS");
            stage="final-stop";
            stopRuntime(ctx,e4);
            b.putString("lifecycle_probe","PASS");
            code=Activity.RESULT_OK;
        } catch(Throwable t) {
            b.putString("lifecycle_probe","FAIL");
            b.putString("failure_step",stage);
            // Fixed booleans only, never exception text, profile names or logs.
            try { b.putString("state_service", service()!=null ? "YES":"NO"); } catch(Throwable ignored) { }
            try { b.putString("state_native", alive() ? "YES":"NO"); } catch(Throwable ignored) { }
            try { b.putString("state_stopped", NexusVpnService.backupRuntimeStopped() ? "YES":"NO"); } catch(Throwable ignored) { }
            try { b.putString("state_owner", ownerService()!=null ? "YES":"NO"); } catch(Throwable ignored) { }
            try { b.putString("state_epoch", OWNER.isCurrent(epoch()) ? "YES":"NO"); } catch(Throwable ignored) { }
        } finally { finish(code,b); }
    }
}
