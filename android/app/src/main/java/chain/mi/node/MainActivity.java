package chain.mi.node;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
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
 * Clean decentralized UI v1.0.4:
 * - Zero plaintext ws:// inputs or private-IP toggles (strictly encrypted P2P: wss:// / chain://).
 * - Focused on live blockchain state, miner countdown, block sequence (showing WHO mined each block),
 *   and verified .chain URLs directory.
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
    private TextView privateKeyText;
    private EditText domainInput;
    private RadioButton modeAuto;
    private RadioButton modeLight;
    private RadioButton modeFull;
    private boolean showPrivateKey = false;
    private boolean prefsReady = false;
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
        prefsReady = true;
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

        root.addView(label("Mi-Chain · Nodo P2P Cifrado", 22, "#f8fafc", true));
        root.addView(label("v1.0.7 · Auto-descubrimiento Wi-Fi · Rotacion VPS", 13, "#94a3b8", false));

        // Status & countdown card
        LinearLayout statusCard = card();
        statusText = label("Estado: Detenido", 16, "#f8fafc", true);
        statsText = label("Sin datos todavia", 13, "#cbd5e1", false);
        statsText.setTypeface(Typeface.MONOSPACE);
        statusCard.addView(statusText);
        statusCard.addView(statsText);
        root.addView(statusCard);

        // Verified .chain routes card
        LinearLayout routesCard = card();
        routesCard.addView(label("ENLACES .CHAIN EN LA BLOCKCHAIN", 11, "#94a3b8", true));
        routesContainer = new LinearLayout(this);
        routesContainer.setOrientation(LinearLayout.VERTICAL);
        routesCard.addView(routesContainer);
        root.addView(routesCard);

        // Direct .chain opener
        LinearLayout openCard = card();
        openCard.addView(label("ABRIR UN ENLACE .CHAIN", 11, "#94a3b8", true));
        domainInput = new EditText(this);
        domainInput.setText("www.chain");
        domainInput.setHint("www.chain");
        domainInput.setHintTextColor(Color.parseColor("#64748b"));
        domainInput.setTextColor(Color.parseColor("#f8fafc"));
        domainInput.setTextSize(14);
        domainInput.setSingleLine(true);
        openCard.addView(domainInput);

        Button openChainBtn = button("Abrir http://dominio.chain", "#0284c7");
        openChainBtn.setOnClickListener(v -> {
            String d = domainInput.getText().toString().trim().toLowerCase()
                    .replace("https://", "").replace("http://", "");
            if (d.isEmpty()) d = "www.chain";
            if (!d.contains(".")) d = d + ".chain";
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("http://" + d + "/")));
        });
        openCard.addView(openChainBtn);
        openCard.addView(label("Nota: desactiva 'DNS privado' en Ajustes -> Red de Android para que Chrome/Firefox abran .chain.",
                11, "#94a3b8", false));
        root.addView(openCard);

        // Block sequence card showing WHO mined each block
        LinearLayout diagCard = card();
        diagCard.addView(label("BLOQUES RECIENTES (MINADOS POR OTROS NODOS O POR TI)", 11, "#94a3b8", true));
        diagText = label("Red cifrada: esperando inicio.", 12, "#fde68a", false);
        diagText.setTypeface(Typeface.MONOSPACE);
        diagCard.addView(diagText);
        blocksText = label("Secuencia: #0 Genesis", 12, "#cbd5e1", false);
        blocksText.setTypeface(Typeface.MONOSPACE);
        diagCard.addView(blocksText);
        root.addView(diagCard);

        // Mode card (zero ws:// box!)
        LinearLayout cfgCard = card();
        cfgCard.addView(label("MODO DE OPERACION DEL NODO", 11, "#94a3b8", true));
        RadioGroup rg = new RadioGroup(this);
        modeAuto = radio("Auto (Ligero en bateria/datos, Minero cargando + Wi-Fi)");
        modeLight = radio("Solo Ligero (ver bloques y enlaces .chain)");
        modeFull = radio("Forzar Completo / Minero");
        rg.addView(modeAuto);
        rg.addView(modeLight);
        rg.addView(modeFull);
        rg.setOnCheckedChangeListener((group, checkedId) -> {
            if (!prefsReady) return;
            saveModePref();
            if (MiChainVpnService.isRunning) {
                launchVpnService(MiChainVpnService.ACTION_RECONNECT);
            }
        });
        cfgCard.addView(rg);
        root.addView(cfgCard);

        // Primary controls
        Button startBtn = button("Conectar red cifrada + VPN .chain", "#2563eb");
        startBtn.setOnClickListener(v -> onStartClicked());
        root.addView(startBtn);

        Button pairBtn = button("Emparejar invitacion cifrada (chain://)", "#334155");
        pairBtn.setOnClickListener(v -> showPairingDialog());
        root.addView(pairBtn);

        Button stopBtn = button("Detener VPN + Nodo", "#475569");
        stopBtn.setOnClickListener(v -> {
            Intent stop = new Intent(this, MiChainVpnService.class).setAction(MiChainVpnService.ACTION_STOP);
            startService(stop);
            toast("Deteniendo nodo...");
        });
        root.addView(stopBtn);

        Button portalBtn = button("Abrir directorio local (127.0.0.1:4001)", "#0f766e");
        portalBtn.setOnClickListener(v -> {
            int port = MiChainVpnService.activeGatewayPort > 0 ? MiChainVpnService.activeGatewayPort : 4001;
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("http://127.0.0.1:" + port + "/")));
        });
        root.addView(portalBtn);

        // Wallet identity card
        LinearLayout wCard = card();
        wCard.addView(label("IDENTIDAD DEL NODO", 11, "#94a3b8", true));
        TextView walletText = label("Node ID: " + localWallet.nodeId + "\nWallet: " + localWallet.address,
                12, "#e2e8f0", false);
        walletText.setTypeface(Typeface.MONOSPACE);
        wCard.addView(walletText);

        Button copyBtn = button("Copiar direccion wallet", "#334155");
        copyBtn.setOnClickListener(v -> copyText("wallet", localWallet.address, "Wallet copiada"));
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

    private void showPairingDialog() {
        EditText input = new EditText(this);
        input.setHint("Pega token cifrado chain://...");
        input.setSingleLine(true);
        SharedPreferences p = getSharedPreferences(MiChainVpnService.PREFS_NAME, MODE_PRIVATE);
        String current = p.getString(MiChainVpnService.KEY_PAIRING_TOKEN, "");
        if (current.toLowerCase().startsWith("chain://") || current.toLowerCase().startsWith("wss://")) {
            input.setText(current);
        }

        new AlertDialog.Builder(this)
                .setTitle("Emparejar red cifrada")
                .setMessage("Solo se aceptan tokens cifrados chain:// o semillas TLS (wss://). Enlaces ws:// sin cifrar estan bloqueados.")
                .setView(input)
                .setPositiveButton("Guardar", (d, w) -> {
                    String val = input.getText().toString().trim();
                    if (!val.isEmpty() && !val.toLowerCase().startsWith("chain://") && !val.toLowerCase().startsWith("wss://")) {
                        toast("Bloqueado: solo se acepta chain:// o wss:// cifrado.");
                        return;
                    }
                    p.edit().putString(MiChainVpnService.KEY_PAIRING_TOKEN, val).apply();
                    if (MiChainVpnService.isRunning) {
                        launchVpnService(MiChainVpnService.ACTION_RECONNECT);
                    }
                    toast(val.isEmpty() ? "Usando semillas por defecto" : "Invitacion cifrada guardada");
                })
                .setNegativeButton("Cancelar", null)
                .show();
    }

    private void onStartClicked() {
        saveModePref();
        if (MiChainVpnService.isRunning) {
            launchVpnService(MiChainVpnService.ACTION_RECONNECT);
            toast("Sincronizando red cifrada...");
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
        String mode = p.getString(MiChainVpnService.KEY_HYBRID_MODE, HybridModePolicy.MODE_AUTO);
        if (HybridModePolicy.MODE_LIGHT.equals(mode)) modeLight.setChecked(true);
        else if (HybridModePolicy.MODE_FULL.equals(mode)) modeFull.setChecked(true);
        else modeAuto.setChecked(true);
    }

    private void saveModePref() {
        String mode = modeLight.isChecked() ? HybridModePolicy.MODE_LIGHT
                : modeFull.isChecked() ? HybridModePolicy.MODE_FULL : HybridModePolicy.MODE_AUTO;
        getSharedPreferences(MiChainVpnService.PREFS_NAME, MODE_PRIVATE).edit()
                .putString(MiChainVpnService.KEY_HYBRID_MODE, mode)
                .apply();
    }

    @SuppressWarnings("unchecked")
    private void renderStatus() {
        if (!MiChainVpnService.isRunning || MiChainVpnService.activeSnapshot == null) {
            statusText.setText("Estado: Detenido");
            statusText.setTextColor(Color.parseColor("#94a3b8"));
            statsText.setText("Pulsa 'Conectar red cifrada + VPN .chain' para ver bloques y enlaces.");
            diagText.setText("Red cifrada inactiva.");
            blocksText.setText("Secuencia: esperando inicio.");
            renderRoutes(null);
            return;
        }
        Map<String, Object> snap = MiChainVpnService.activeSnapshot;
        Map<String, Object> mode = (Map<String, Object>) snap.get("mode");
        boolean mining = mode != null && Boolean.TRUE.equals(mode.get("miningAllowed"));
        String mState = String.valueOf(snap.get("miningState"));
        String countdown = String.valueOf(snap.get("nextBlockCountdown"));
        String intervalLabel = String.valueOf(snap.get("blockIntervalLabel"));

        List<Object> recents = (List<Object>) snap.get("recentBlocks");
        if (recents != null && !recents.isEmpty() && recents.get(0) instanceof Map) {
            Map<String, Object> latest = (Map<String, Object>) recents.get(0);
            long idx = latest.get("index") instanceof Number ? ((Number) latest.get("index")).longValue() : 0L;
            long ts = latest.get("timestamp") instanceof Number ? ((Number) latest.get("timestamp")).longValue() : 0L;
            long interval = snap.get("blockIntervalMs") instanceof Number
                    ? ((Number) snap.get("blockIntervalMs")).longValue() : ChainCore.DEFAULT_BLOCK_INTERVAL_MS;
            if (idx >= 1L && interval > 0L) {
                countdown = ChainCore.formatDurationMs(Math.max(0L, (ts + interval) - System.currentTimeMillis()));
            }
        }

        String mStateRaw = String.valueOf(snap.get("miningState"));
        String reasonRaw = mode != null ? String.valueOf(mode.get("reason")) : "";
        String batStr = snap.get("batteryPct") instanceof Number && ((Number) snap.get("batteryPct")).intValue() >= 0
                ? " (" + ((Number) snap.get("batteryPct")).intValue() + "%)" : "";
        String mState;
        if ("hashing".equals(mStateRaw)) mState = "Minando ahora (" + snap.get("hashRateHps") + " H/s)";
        else if ("waiting_interval".equals(mStateRaw)) mState = "Activa (esperando " + countdown + ")";
        else if ("waiting_sync".equals(mStateRaw)) mState = "Sincronizando cadena...";
        else if ("ready".equals(mStateRaw)) mState = "Lista para minar #" + snap.get("nextBlockIndex");
        else if ("configured_light".equals(reasonRaw)) mState = "Pausada (elegiste Solo Ligero)";
        else if ("mobile_on_battery".equals(reasonRaw)) mState = "En espera: conecta el cargador" + batStr;
        else if ("mobile_metered_network".equals(reasonRaw)) mState = "En espera: conectate a Wi-Fi";
        else if ("mobile_battery_and_metered".equals(reasonRaw)) mState = "En espera: bateria + datos" + batStr;
        else mState = "Pausada (modo ligero)";

        Map<String, Object> vps = (Map<String, Object>) snap.get("vps");
        String vpsRole = "configured_light".equals(reasonRaw)
                ? "En espera (Solo Ligero)"
                : ("mobile_on_battery".equals(reasonRaw)
                    ? "En espera (cargador desconectado" + batStr + ")"
                    : "En espera (al cargar + Wi-Fi eres VPS)");
        if (vps != null) {
            String r = String.valueOf(vps.get("selfRole"));
            Object pool = vps.get("poolSize");
            Object rank = vps.get("selfRank");
            if ("PRIMARY_VPS".equals(r)) vpsRole = "PRIMARY_VPS (turno #1/" + pool + ")";
            else if ("ROTATING_VPS".equals(r)) vpsRole = "ROTATING_VPS (turno #" + rank + "/" + pool + ")";
        }

        statusText.setText(mining ? "Activo · COMPLETO + MINERO + VPS" : "Activo · MODO LIGERO (.chain DNS)");
        statusText.setTextColor(Color.parseColor(mining ? "#4ade80" : "#38bdf8"));
        statsText.setText(
                "Peers:     " + snap.get("peerCount") + " (canal cifrado TLS pineado)\n"
                        + "Rol VPS:   " + vpsRole + "\n"
                        + "Enlaces:   " + snap.get("publicDomainCount") + " .chain verificados\n"
                        + "Cadena:    Bloque #" + snap.get("chainHeight") + " (minados aqui: " + snap.get("blocksMined") + ")\n"
                        + "Saldo:     " + snap.get("balance") + " tokens (2/bloque)\n"
                        + "Cadencia:  " + intervalLabel + " | Prox #" + snap.get("nextBlockIndex") + ": " + countdown + "\n"
                        + "Mineria:   " + mState
        );

        diagText.setText("Estado: " + snap.get("lastEvent"));

        StringBuilder bs = new StringBuilder();
        if (recents != null && !recents.isEmpty()) {
            for (Object o : recents) {
                if (!(o instanceof Map)) continue;
                Map<String, Object> b = (Map<String, Object>) o;
                String h = String.valueOf(b.get("hash"));
                if (h.length() > 10) h = h.substring(0, 10) + "..";
                String who = String.valueOf(b.get("minerLabel"));
                if (bs.length() > 0) bs.append('\n');
                bs.append("#").append(b.get("index"))
                        .append(" · ").append(who)
                        .append(" · ").append(h)
                        .append(" (tx=").append(b.get("txCount")).append(")");
            }
        } else {
            bs.append("#0 Genesis");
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
                    "Sin enlaces .chain sincronizados aun. Cuando la red cifrada tenga nodos semilla conectados, apareceran aqui automaticamente.",
                    12, "#94a3b8", false));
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

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }
}
