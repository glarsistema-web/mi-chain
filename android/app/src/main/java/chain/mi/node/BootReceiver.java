package chain.mi.node;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;

/**
 * Restarts MiChainVpnService on boot only if VPN permission was already granted by the user.
 */
public final class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
        if (VpnService.prepare(context) == null) {
            Intent svc = new Intent(context, MiChainVpnService.class).setAction(MiChainVpnService.ACTION_START);
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(svc);
                } else {
                    context.startService(svc);
                }
            } catch (Exception ignored) {
                // Android 12+ may restrict background FGS starts; user can reopen the app.
            }
        }
    }
}
