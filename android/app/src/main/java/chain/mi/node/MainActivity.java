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

import chain.mi.node.core.ChainCore;
import chain.mi.node.core.HybridModePolicy;
import chain.mi.node.core.Wallet;

import java.io.File;
import java.util.List;
import java.util.Map;

/**
 * Mobile control UI v1.0.1 showing live countdown timer, mining sequence,
 * P2P bootstrap diagnostics, direct .chain opener, and Android Private DNS guidance.
 */
public final class MainActivity extends Activity {
    private static final int REQ_VPN = 101;
    private static final int REQ_NOTIF = 102;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private TextView statusText;
    private TextView statsText;
    private TextView diagText;
    private TextView blocksText;
    private LinearLayout routesContainer;
    private String lastRoutesSignature = "";
    private TextView walletText;
    private TextView privateKeyText;
    private EditText bootstrapInput;
    private EditText domainInput;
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
            handler.postDelayed(this, 1000L);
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
            launchVpnService(MiChainVpnService.ACTION_START);
        }
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(Color.parseColor("#0b1120"));

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(18);
        root.setPadding(pad, dp(26), pad, dp(34));
        scroll.addView(root);

        root.addView(label("Mi-Chain · Nodo & VPN .chain", 22, "#f8fafc", true));
        root.addView(label("v1.0.3 · DNS local sin root · 2 tokens / 20 min", 13, "#94a3b8", false));

        // Status & mining countdown card
        LinearLayout statusCard = card();
        statusText = label("Estado: Detenido", 16, "#f8fafc", true);
        statsText = label("Sin datos todavia", 13, "#cbd5e1", false);
        statsText.setTypeface(Typeface.MONOSPACE);
        statusCard.addView(statusText);
        statusCard.addView(statsText);
        root.addView(statusCard);

        // Diagnostics + block sequence card
        LinearLayout diagCard = card();
        diagCard.addView(label("DIAGNOSTICO P2P Y SECUENCIA DE BLOQUES", 11, "#94a3b8", true));
        diagText = label("Sin bootstrap configurado", 12, "#fde68a", false);
        diagText.setTypeface(Typeface.MONOSPACE);
        diagCard.addView(diagText);
        blocksText = label("Bloques: #0 Genesis", 12, "#cbd5e1", false);
        blocksText.setTypeface(Typeface.MONOSPACE);
        diagCard.addView(blocksText);
        root.addView(diagCard);

        // Open .chain domain directly
        LinearLayout openCard = card();
        openCard.addView(label("ABRIR ENLACE .CHAIN EN EL NAVEGADOR", 11, "#94a3b8", true));
        domainInput = new EditText(this);
        domainInput.setText("web.chain");
        domainInput.setHint("web.chain");
        domainInput.setHintTextColor(Color.parseColor("#64748b"));
        domainInput.setTextColor(Color.parseColor("#f8fafc"));
        domainInput.setTextSize(14);
        domainInput.setSingleLine(true);
        openCard.addView(domainInput);

        Button openChainBtn = button("Abrir http://dominio.chain", "#0284c7");
        openChainBtn.setOnClickListener(v -> {
            String d = domainInput.getText().toString().trim().toLowerCase()
                    .replace("https://", "").replace("http://", "");
            if (d.isEmpty()) d = "web.chain";
            if (!d.contains(".")) d = d + ".chain";
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("http://" + d + "/")));
        });
        openCard.addView(openChainBtn);
        openCard.addView(label("Importante: desactiva 'DNS privado' en Ajustes -> Red de Android para que Chrome/Firefox usen .chain.",
                11, "#94a3b8", false));
        root.addView(openCard);

        // My .chain routes card (shows URLs, block#, contentHash, and copyable PC publish command)
        LinearLayout routesCard = card();
        routesCard.addView(label("MIS RUTAS .CHAIN (VERIFICADAS EN RED)", 11, "#94a3b8", true));
        routesContainer = new LinearLayout(this);
        routesContainer.setOrientation(LinearLayout.VERTICAL);
        routesCard.addView(routesContainer);
        root.addView(routesCard);

        // Config card
        LinearLayout cfgCard = card();
        cfgCard.addView(label("NODO BOOTSTRAP O TOKEN chain://", 11, "#94a3b8", true));
        bootstrapInput = new EditText(this);
        bootstrapInput.setHint("wss://tu-relay, chain://... o ws://IP_PC:3001");
        bootstrapInput.setHintTextColor(Color.parseColor("#64748b"));
        bootstrapInput.setTextColor(Color.parseColor("#f8fafc"));
        bootstrapInput.setTextSize(13);
        bootstrapInput.setSingleLine(true);
        cfgCard.addView(bootstrapInput);
        cfgCard.addView(label("127.0.0.1:3001 NO recibe conexiones del movil. En tu PC usa --host 0.0.0.0 (Wi-Fi) o Tailscale/VPS.",
                11, "#94a3b8", false));

        localModeCheck = new CheckBox(this);
        localModeCheck.setText("Permitir IPs privadas/Wi-Fi/Tailscale y ws:// (modo local)");
        localModeCheck.setTextColor(Color.parseColor("#cbd5e1"));
        localModeCheck.setTextSize(13);
        cfgCard.addView(localModeCheck);

        cfgCard.addView(label("MODO HIBRIDO", 11, "#94a3b8", true));
        RadioGroup rg = new RadioGroup(this);
        modeAuto = radio("Auto (Ligero en bateria/datos, Minero cargando + Wi-Fi)");
        modeLight = radio("Solo Ligero (DNS .chain + bajo consumo)");
        modeFull = radio("Forzar Completo / Minero (mina ahora aunque no haya peers)");
        rg.addView(modeAuto);
        rg.addView(modeLight);
        rg.addView(modeFull);
        cfgCard.addView(rg);
        root.addView(cfgCard);

        // Action buttons
        Button startBtn = button("Conectar / Aplicar y Reconectar", "#2563eb");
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
        if (MiChainVpnService.isRunning) {
            launchVpnService(MiChainVpnService.ACTION_RECONNECT);
            toast("Aplicando configuracion y reconectando...");
            return;
        }
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            startActivityForResult(prep, REQ_VPN);
        } else {
            launchVpnService(MiChainVpnService.ACTION_START);
        }
    }

    private void launchVpnService(String action) {
        Intent start = new Intent(this, MiChainVpnService.class).setAction(action);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(start);
        } else {
            startService(start);
        }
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
            statsText.setText("Pulsa 'Conectar / Aplicar y Reconectar' para iniciar el nodo y resolver http://*.chain.");
            diagText.setText("Sin conexion activa.");
            blocksText.setText("Secuencia: esperando inicio.");
            renderRoutes(null);
            return;
        }
        Map<String, Object> snap = MiChainVpnService.activeSnapshot;
        Map<String, Object> mode = (Map<String, Object>) snap.get("mode");
        boolean mining = mode != null && Boolean.TRUE.equals(mode.get("miningAllowed"));
        String reason = mode != null ? String.valueOf(mode.get("reason")) : "";
        String mState = String.valueOf(snap.get("miningState"));
        String countdown = String.valueOf(snap.get("nextBlockCountdown"));
        String intervalLabel = String.valueOf(snap.get("blockIntervalLabel"));

        // Recompute smooth countdown client-side from latest block timestamp
        List<Object> recents = (List<Object>) snap.get("recentBlocks");
        if (recents != null && !recents.isEmpty() && recents.get(0) instanceof Map) {
            Map<String, Object> latest = (Map<String, Object>) recents.get(0);
            long idx = latest.get("index") instanceof Number ? ((Number) latest.get("index")).longValue() : 0L;
            long ts = latest.get("timestamp") instanceof Number ? ((Number) latest.get("timestamp")).longValue() : 0L;
            long interval = snap.get("blockIntervalMs") instanceof Number ? ((Number) snap.get("blockIntervalMs")).longValue() : ChainCore.DEFAULT_BLOCK_INTERVAL_MS;
            if (idx >= 1L && interval > 0L) {
                long rem = Math.max(0L, (ts + interval) - System.currentTimeMillis());
                countdown = ChainCore.formatDurationMs(rem);
            }
        }

        statusText.setText(mining ? "Activo · COMPLETO + MINERO" : "Activo · MODO LIGERO (.chain DNS)");
        statusText.setTextColor(Color.parseColor(mining ? "#4ade80" : "#38bdf8"));
        statsText.setText(
                "Motivo:    " + reason + "\n"
                        + "Peers:     " + snap.get("peerCount") + " | Enlaces .chain: " + snap.get("publicDomainCount") + "\n"
                        + "Cadena:    Bloque #" + snap.get("chainHeight") + " (minados: " + snap.get("blocksMined") + ")\n"
                        + "Saldo:     " + snap.get("balance") + " tokens (2/bloque)\n"
                        + "Cadencia:  " + intervalLabel + " | Prox #" + snap.get("nextBlockIndex") + ": " + countdown + "\n"
                        + "Mineria:   " + mState + " (nonce=" + snap.get("miningNonce") + ", " + snap.get("hashRateHps") + " H/s)"
        );

        StringBuilder d = new StringBuilder();
        d.append("Evento: ").append(snap.get("lastEvent"));
        List<Object> rej = (List<Object>) snap.get("rejectedTargets");
        if (rej != null && !rej.isEmpty()) {
            d.append("\nBloqueado: ").append(rej.get(0));
        }
        diagText.setText(d.toString());

        StringBuilder bs = new StringBuilder("Secuencia de bloques:");
        if (recents != null) {
            for (Object o : recents) {
                if (!(o instanceof Map)) continue;
                Map<String, Object> b = (Map<String, Object>) o;
                String h = String.valueOf(b.get("hash"));
                if (h.length() > 12) h = h.substring(0, 12) + "..";
                bs.append("\n  #").append(b.get("index")).append(" ").append(h)
                        .append(" (tx=").append(b.get("txCount")).append(")");
            }
        }
        blocksText.setText(bs.toString());
        renderRoutes((List<Object>) snap.get("publicDomains"));
    }

    @SuppressWarnings("unchecked")
    private void renderRoutes(List<Object> domains) {
        if (routesContainer == null) return;
        StringBuilder sig = new StringBuilder();
        if (domains != null) {
            for (Object o : domains) {
                if (!(o instanceof Map)) continue;
                Map<String, Object> d = (Map<String, Object>) o;
                sig.append(d.get("name")).append(':').append(d.get("blockIndex"))
                        .append(':').append(d.get("contentHash")).append('|');
            }
        }
        String newSig = sig.toString();
        if (newSig.equals(lastRoutesSignature) && routesContainer.getChildCount() > 0) {
            return;
        }
        lastRoutesSignature = newSig;
        routesContainer.removeAllViews();

        if (domains == null || domains.isEmpty()) {
            routesContainer.addView(label(
                    "Sin rutas .chain cacheadas todavia. Conecta a tu PC para descubrirlas, o crea una nueva desde la PC:",
                    12, "#94a3b8", false));
            Button sampleBtn = button("Copiar comando para nueva ruta", "#334155");
            sampleBtn.setOnClickListener(v -> copyText(
                    "cmd-new-chain",
                    "chain-publica mi-web.chain --file \"$env:USERPROFILE\\Desktop\\mi-web.html\" --title \"Mi Web .chain\"",
                    "Comando copiado para tu PC"));
            routesContainer.addView(sampleBtn);
            return;
        }

        int port = MiChainVpnService.activeGatewayPort > 0 ? MiChainVpnService.activeGatewayPort : 4001;
        for (Object o : domains) {
            if (!(o instanceof Map)) continue;
            Map<String, Object> d = (Map<String, Object>) o;
            String name = String.valueOf(d.get("name"));
            String blk = String.valueOf(d.get("blockIndex"));
            String hash = String.valueOf(d.get("contentHash"));
            String hashShort = hash.length() > 14 ? hash.substring(0, 14) + "..." : hash;
            String baseName = name.endsWith(".chain") ? name.substring(0, name.length() - 6) : name;
            String pcCmd = "chain-publica " + name + " --file \"$env:USERPROFILE\\Desktop\\" + baseName + ".html\" --title \"" + name + "\"";

            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.VERTICAL);
            int rp = dp(10);
            row.setPadding(rp, rp, rp, rp);
            GradientDrawable rbg = new GradientDrawable();
            rbg.setColor(Color.parseColor("#0f172a"));
            rbg.setCornerRadius(dp(8));
            rbg.setStroke(dp(1), Color.parseColor("#334155"));
            row.setBackground(rbg);
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            rlp.topMargin = dp(8);
            row.setLayoutParams(rlp);

            row.addView(label(name + "  ·  Bloque #" + blk, 14, "#38bdf8", true));
            TextView meta = label(
                    "URL:    http://" + name + "/\n"
                            + "Local:  http://127.0.0.1:" + port + "/ver/" + name + "\n"
                            + "Hash:   " + hashShort,
                    11, "#cbd5e1", false);
            meta.setTypeface(Typeface.MONOSPACE);
            row.addView(meta);

            LinearLayout btns = new LinearLayout(this);
            btns.setOrientation(LinearLayout.HORIZONTAL);
            LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            blp.topMargin = dp(6);
            btns.setLayoutParams(blp);

            Button openBtn = smallButton("Abrir", "#0284c7");
            openBtn.setOnClickListener(v ->
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("http://" + name + "/"))));
            LinearLayout.LayoutParams leftLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            leftLp.rightMargin = dp(6);
            openBtn.setLayoutParams(leftLp);

            Button copyCmdBtn = smallButton("Copiar cmd PC", "#334155");
            copyCmdBtn.setOnClickListener(v -> copyText("cmd-" + name, pcCmd, "Comando de " + name + " copiado"));
            LinearLayout.LayoutParams rightLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.3f);
            copyCmdBtn.setLayoutParams(rightLp);

            btns.addView(openBtn);
            btns.addView(copyCmdBtn);
            row.addView(btns);
            routesContainer.addView(row);
        }
    }

    private void copyText(String label, String text, String toastMsg) {
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText(label, text));
            toast(toastMsg);
        }
    }

    private Button smallButton(String text, String hexBg) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(12);
        b.setTextColor(Color.WHITE);
        b.setGravity(Gravity.CENTER);
        b.setPadding(dp(8), dp(6), dp(8), dp(6));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor(hexBg));
        bg.setCornerRadius(dp(8));
        b.setBackground(bg);
        return b;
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
