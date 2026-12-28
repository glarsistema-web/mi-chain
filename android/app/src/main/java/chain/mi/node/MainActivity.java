package chain.mi.node;

import android.Manifest;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import chain.mi.node.core.HybridModePolicy;
import chain.mi.node.core.Wallet;

import java.io.File;
import java.util.Map;

/**
 * Clean dark-themed control UI for Mi-Chain Android VPN + Hybrid P2P Node.
 * Built programmatically to keep dependencies and XML boilerplate at zero.
 */
public final class MainActivity extends Activity {
    private static final int REQ_VPN = 101;
    private static final int REQ_NOTIF = 102;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private TextView statusText;
    private TextView statsText;
    private TextView walletText;
    private TextView privateKeyText;
    private EditText bootstrapInput;
    private CheckBox localModeCheck;
    private RadioButton modeAuto;
    private RadioButton modeLight;
    private RadioButton modeFull;
    private boolean showPrivateKey = false;
    private Wallet localWallet;

    private final Runnable uiTick = new Runnable() {
        @Override
        public void run() {
            renderStatus();
            handler.postDelayed(this, 2000L);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        localWallet = Wallet.loadOrCreate(new File(getFilesDir(), "wallet.json"));
        buildUi();
        loadPrefs();
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
        }
        renderStatus();
    }

    @Override
    protected void onResume() {
        super.onResume();
        handler.post(uiTick);
    }

    @Override
    protected void onPause() {
        handler.removeCallbacks(uiTick);
        super.onPause();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_VPN && resultCode == RESULT_OK) {
            launchVpnService();
        }
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(Color.parseColor("#0b1120"));

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(18);
        root.setPadding(pad, dp(28), pad, dp(32));
        scroll.addView(root);

        TextView title = label("Mi-Chain · Nodo & VPN .chain", 22, "#f8fafc", true);
        root.addView(title);
        root.addView(label("DNS local sin root · Modo ligero en datos · Minero cargando en Wi-Fi",
                13, "#94a3b8", false));

        // Status card
        LinearLayout statusCard = card();
        statusText = label("Estado: Detenido", 16, "#f8fafc", true);
        statsText = label("Sin datos todavia", 13, "#cbd5e1", false);
        statsText.setTypeface(Typeface.MONOSPACE);
        statusCard.addView(statusText);
        statusCard.addView(statsText);
        root.addView(statusCard);

        // Config card
        LinearLayout cfgCard = card();
        cfgCard.addView(label("NODO BOOTSTRAP O TOKEN chain://", 11, "#94a3b8", true));
        bootstrapInput = new EditText(this);
        bootstrapInput.setHint("wss://tu-relay o chain://... (o ws://100.x.x.x:3001 con Tailscale)");
        bootstrapInput.setHintTextColor(Color.parseColor("#64748b"));
        bootstrapInput.setTextColor(Color.parseColor("#f8fafc"));
        bootstrapInput.setTextSize(13);
        bootstrapInput.setSingleLine(true);
        cfgCard.addView(bootstrapInput);

        localModeCheck = new CheckBox(this);
        localModeCheck.setText("Permitir IPs privadas/Tailscale y ws:// (modo local)");
        localModeCheck.setTextColor(Color.parseColor("#cbd5e1"));
        localModeCheck.setTextSize(13);
        cfgCard.addView(localModeCheck);

        cfgCard.addView(label("MODO HIBRIDO", 11, "#94a3b8", true));
        RadioGroup rg = new RadioGroup(this);
        modeAuto = radio("Auto (Ligero en bateria/datos, Minero cargando + Wi-Fi)");
        modeLight = radio("Solo Ligero (ahorro bateria/datos + DNS .chain)");
        modeFull = radio("Forzar Completo / Minero");
        rg.addView(modeAuto);
        rg.addView(modeLight);
        rg.addView(modeFull);
        cfgCard.addView(rg);
        root.addView(cfgCard);

        // Action buttons
        Button startBtn = button("Conectar VPN + Nodo", "#2563eb");
        startBtn.setOnClickListener(v -> onStartClicked());
        root.addView(startBtn);

        Button stopBtn = button("Detener VPN + Nodo", "#475569");
        stopBtn.setOnClickListener(v -> {
            Intent stop = new Intent(this, MiChainVpnService.class).setAction(MiChainVpnService.ACTION_STOP);
            startService(stop);
            toast("Deteniendo nodo...");
        });
        root.addView(stopBtn);

        Button portalBtn = button("Abrir portal local (127.0.0.1:4001)", "#0f766e");
        portalBtn.setOnClickListener(v -> {
            int port = MiChainVpnService.activeGatewayPort > 0 ? MiChainVpnService.activeGatewayPort : 4001;
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("http://127.0.0.1:" + port + "/")));
        });
        root.addView(portalBtn);

        // Wallet card
        LinearLayout wCard = card();
        wCard.addView(label("IDENTIDAD LOCAL DEL NODO", 11, "#94a3b8", true));
        walletText = label("Node ID: " + localWallet.nodeId + "\nWallet: " + localWallet.address,
                12, "#e2e8f0", false);
        walletText.setTypeface(Typeface.MONOSPACE);
        wCard.addView(walletText);

        Button copyBtn = button("Copiar direccion wallet", "#334155");
        copyBtn.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("wallet", localWallet.address));
                toast("Wallet copiada");
            }
        });
        wCard.addView(copyBtn);

        privateKeyText = label("", 11, "#fca5a5", false);
        privateKeyText.setTypeface(Typeface.MONOSPACE);
        wCard.addView(privateKeyText);

        Button privBtn = button("Mostrar / ocultar clave privada", "#7f1d1d");
        privBtn.setOnClickListener(v -> {
            showPrivateKey = !showPrivateKey;
            renderPrivateKey();
        });
        wCard.addView(privBtn);
        root.addView(wCard);

        renderPrivateKey();
        setContentView(scroll);
    }

    private void onStartClicked() {
        savePrefs();
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            startActivityForResult(prep, REQ_VPN);
        } else {
            launchVpnService();
        }
    }

    private void launchVpnService() {
        Intent start = new Intent(this, MiChainVpnService.class).setAction(MiChainVpnService.ACTION_START);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(start);
        } else {
            startService(start);
        }
        toast("Iniciando VPN + nodo Mi-Chain...");
    }

    private void loadPrefs() {
        SharedPreferences p = getSharedPreferences(MiChainVpnService.PREFS_NAME, MODE_PRIVATE);
        bootstrapInput.setText(p.getString(MiChainVpnService.KEY_BOOTSTRAP, ""));
        localModeCheck.setChecked(p.getBoolean(MiChainVpnService.KEY_LOCAL_MODE, false));
        String mode = p.getString(MiChainVpnService.KEY_HYBRID_MODE, HybridModePolicy.MODE_AUTO);
        if (HybridModePolicy.MODE_LIGHT.equals(mode)) modeLight.setChecked(true);
        else if (HybridModePolicy.MODE_FULL.equals(mode)) modeFull.setChecked(true);
        else modeAuto.setChecked(true);
    }

    private void savePrefs() {
        String mode = modeLight.isChecked() ? HybridModePolicy.MODE_LIGHT
                : modeFull.isChecked() ? HybridModePolicy.MODE_FULL : HybridModePolicy.MODE_AUTO;
        getSharedPreferences(MiChainVpnService.PREFS_NAME, MODE_PRIVATE).edit()
                .putString(MiChainVpnService.KEY_BOOTSTRAP, bootstrapInput.getText().toString().trim())
                .putBoolean(MiChainVpnService.KEY_LOCAL_MODE, localModeCheck.isChecked())
                .putString(MiChainVpnService.KEY_HYBRID_MODE, mode)
                .apply();
    }

    @SuppressWarnings("unchecked")
    private void renderStatus() {
        if (!MiChainVpnService.isRunning || MiChainVpnService.activeSnapshot == null) {
            statusText.setText("Estado: Detenido");
            statusText.setTextColor(Color.parseColor("#94a3b8"));
            statsText.setText("Pulsa 'Conectar VPN + Nodo' para resolver http://*.chain y participar en la red.");
            return;
        }
        Map<String, Object> snap = MiChainVpnService.activeSnapshot;
        Map<String, Object> mode = (Map<String, Object>) snap.get("mode");
        String eff = mode != null ? String.valueOf(mode.get("effectiveMode")) : "?";
        String reason = mode != null ? String.valueOf(mode.get("reason")) : "";
        boolean mining = mode != null && Boolean.TRUE.equals(mode.get("miningAllowed"));

        statusText.setText(mining ? "Activo · MODO COMPLETO + MINERO" : "Activo · MODO LIGERO (.chain DNS)");
        statusText.setTextColor(Color.parseColor(mining ? "#4ade80" : "#38bdf8"));
        statsText.setText(
                "Motivo:   " + reason + "\n"
                        + "Peers:    " + snap.get("peerCount") + "\n"
                        + "Bloque:   #" + snap.get("chainHeight") + " (minados: " + snap.get("blocksMined") + ")\n"
                        + "Saldo:    " + snap.get("balance") + " tokens\n"
                        + "Evento:   " + snap.get("lastEvent") + "\n"
                        + "Gateway:  http://127.0.0.1:" + MiChainVpnService.activeGatewayPort + "/"
        );
    }

    private void renderPrivateKey() {
        if (showPrivateKey) {
            privateKeyText.setText("SECRETA (nunca la compartas):\n" + localWallet.privateKey);
        } else {
            privateKeyText.setText("Clave privada oculta por seguridad.");
        }
    }

    private LinearLayout card() {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.VERTICAL);
        int p = dp(14);
        ll.setPadding(p, p, p, p);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor("#1e293b"));
        bg.setCornerRadius(dp(12));
        bg.setStroke(dp(1), Color.parseColor("#334155"));
        ll.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(14);
        ll.setLayoutParams(lp);
        return ll;
    }

    private TextView label(String text, float sp, String hexColor, boolean bold) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(sp);
        tv.setTextColor(Color.parseColor(hexColor));
        if (bold) tv.setTypeface(null, Typeface.BOLD);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(6);
        tv.setLayoutParams(lp);
        return tv;
    }

    private RadioButton radio(String text) {
        RadioButton rb = new RadioButton(this);
        rb.setText(text);
        rb.setTextColor(Color.parseColor("#e2e8f0"));
        rb.setTextSize(13);
        return rb;
    }

    private Button button(String text, String hexBg) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(Color.WHITE);
        b.setGravity(Gravity.CENTER);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor(hexBg));
        bg.setCornerRadius(dp(10));
        b.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(12);
        b.setLayoutParams(lp);
        return b;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }
}
