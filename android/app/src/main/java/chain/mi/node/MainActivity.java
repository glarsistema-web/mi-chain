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
import android.text.Editable;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import chain.mi.node.core.ChainCore;
import chain.mi.node.core.HybridModePolicy;
import chain.mi.node.core.JsonCodec;
import chain.mi.node.core.P2PNodeEngine;
import chain.mi.node.core.Wallet;

import java.io.File;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Mi-Chain Android v1.0.8 — modern, paginated 4-tab console:
 * 1. Inicio: compact status hero, 2x2 metrics, segmented mode switch, single VPN toggle.
 * 2. Enlaces: searchable, paginated, collapsible .chain directory + in-app AES-GCM publisher.
 * 3. Bloques: paginated chain explorer (newest first, tap to expand details).
 * 4. Wallet: node identity, private key toggle, pairing token, local portal shortcut.
 */
public final class MainActivity extends Activity {
    private static final int REQ_VPN = 101;
    private static final int REQ_NOTIF = 102;
    private static final int DOMAINS_PER_PAGE = 8;
    private static final int BLOCKS_PER_PAGE = 10;

    // Minimalist obsidian palette
    private static final int BG = Color.parseColor("#090C10");
    private static final int SURFACE = Color.parseColor("#121720");
    private static final int SURFACE_ALT = Color.parseColor("#18202C");
    private static final int BORDER = Color.parseColor("#222B3A");
    private static final int INK = Color.parseColor("#F3F6FA");
    private static final int MUTED = Color.parseColor("#7D889B");
    private static final int ACCENT = Color.parseColor("#3B82F6");
    private static final int GREEN = Color.parseColor("#22C55E");
    private static final int AMBER = Color.parseColor("#F59E0B");
    private static final int DANGER = Color.parseColor("#DC2626");
    private static final int DANGER_SOFT = Color.parseColor("#3B1418");

    private final Handler handler = new Handler(Looper.getMainLooper());
    private Wallet localWallet;
    private int activeTab = 0;

    // Header
    private View statusDot;
    private TextView modePill;

    // Tab views & bottom nav
    private final View[] tabPages = new View[4];
    private final TextView[] navLabels = new TextView[4];
    private final View[] navBars = new View[4];

    // Inicio widgets
    private TextView heroBalance;
    private TextView heroHeight;
    private TextView heroStateLine;
    private TextView metricPeers;
    private TextView metricMining;
    private TextView metricMiningSub;
    private TextView metricVps;
    private TextView metricDomains;
    private TextView statusFootnote;
    private TextView powerBtn;
    private final TextView[] segBtns = new TextView[3];
    private String selectedMode = HybridModePolicy.MODE_AUTO;

    // Enlaces widgets & pagination state
    private EditText domainSearch;
    private LinearLayout domainListContainer;
    private TextView domainPageInfo;
    private TextView domainPrevBtn;
    private TextView domainNextBtn;
    private int domainPage = 0;
    private String domainFilter = "";
    private String expandedDomain = null;
    private String lastDomainRenderSig = "";

    // Bloques widgets & pagination state
    private TextView blocksMeta;
    private LinearLayout blockListContainer;
    private TextView blockPageInfo;
    private TextView blockPrevBtn;
    private TextView blockNextBtn;
    private int blockPage = 0;
    private long expandedBlockIndex = -1L;
    private String lastBlockRenderSig = "";

    // Wallet widgets
    private TextView privKeyView;
    private boolean showPrivKey = false;

    private final Runnable uiTick = new Runnable() {
        @Override
        public void run() {
            renderAll();
            handler.postDelayed(this, 1000L);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        localWallet = Wallet.loadOrCreate(new File(getFilesDir(), "wallet.json"));
        selectedMode = getSharedPreferences(MiChainVpnService.PREFS_NAME, MODE_PRIVATE)
                .getString(MiChainVpnService.KEY_HYBRID_MODE, HybridModePolicy.MODE_AUTO);
        buildShell();
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
        }
        renderAll();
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
            launchService(MiChainVpnService.ACTION_START);
        }
    }

    private void buildShell() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);

        // Compact single-line top bar
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(18), dp(22), dp(18), dp(12));

        statusDot = new View(this);
        GradientDrawable dotBg = new GradientDrawable();
        dotBg.setShape(GradientDrawable.OVAL);
        dotBg.setColor(MUTED);
        statusDot.setBackground(dotBg);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(9), dp(9));
        dotLp.rightMargin = dp(10);
        header.addView(statusDot, dotLp);

        TextView brand = text("Mi-Chain", 19, INK, true);
        LinearLayout.LayoutParams brandLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        header.addView(brand, brandLp);

        modePill = text("OFF", 11, MUTED, true);
        modePill.setPadding(dp(10), dp(4), dp(10), dp(4));
        modePill.setBackground(pill(SURFACE_ALT, BORDER, 999));
        header.addView(modePill);
        root.addView(header);

        // Subtle divider
        root.addView(divider());

        // Swappable page host
        FrameLayout contentHost = new FrameLayout(this);
        LinearLayout.LayoutParams hostLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        tabPages[0] = buildHomeTab();
        tabPages[1] = buildDomainsTab();
        tabPages[2] = buildBlocksTab();
        tabPages[3] = buildWalletTab();
        for (int i = 0; i < 4; i++) {
            tabPages[i].setVisibility(i == 0 ? View.VISIBLE : View.GONE);
            contentHost.addView(tabPages[i], new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        }
        root.addView(contentHost, hostLp);

        // Bottom navigation bar
        root.addView(divider());
        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setBackgroundColor(Color.parseColor("#0C1017"));
        nav.setPadding(dp(6), dp(4), dp(6), dp(8));
        String[] titles = {"Inicio", "Enlaces", "Bloques", "Wallet"};
        for (int i = 0; i < 4; i++) {
            final int idx = i;
            LinearLayout item = new LinearLayout(this);
            item.setOrientation(LinearLayout.VERTICAL);
            item.setGravity(Gravity.CENTER_HORIZONTAL);
            item.setPadding(dp(4), dp(6), dp(4), dp(4));
            View bar = new View(this);
            bar.setBackground(pill(i == 0 ? ACCENT : Color.TRANSPARENT, Color.TRANSPARENT, 999));
            LinearLayout.LayoutParams barLp = new LinearLayout.LayoutParams(dp(26), dp(3));
            barLp.bottomMargin = dp(6);
            item.addView(bar, barLp);

            TextView lbl = text(titles[i], 12, i == 0 ? INK : MUTED, i == 0);
            lbl.setGravity(Gravity.CENTER);
            item.addView(lbl);
            item.setOnClickListener(v -> selectTab(idx));

            navBars[i] = bar;
            navLabels[i] = lbl;
            nav.addView(item, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        }
        root.addView(nav);
        setContentView(root);
    }

    private void selectTab(int idx) {
        activeTab = idx;
        for (int i = 0; i < 4; i++) {
            tabPages[i].setVisibility(i == idx ? View.VISIBLE : View.GONE);
            navBars[i].setBackground(pill(i == idx ? ACCENT : Color.TRANSPARENT, Color.TRANSPARENT, 999));
            navLabels[i].setTextColor(i == idx ? INK : MUTED);
            navLabels[i].setTypeface(null, i == idx ? Typeface.BOLD : Typeface.NORMAL);
        }
        lastDomainRenderSig = "";
        lastBlockRenderSig = "";
        renderAll();
    }

    private View buildHomeTab() {
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        LinearLayout page = pageCol();

        // Compact hero card
        LinearLayout hero = card(dp(18));
        heroStateLine = text("Nodo desconectado", 12, MUTED, true);
        hero.addView(heroStateLine);

        LinearLayout heroRow = new LinearLayout(this);
        heroRow.setOrientation(LinearLayout.HORIZONTAL);
        heroRow.setGravity(Gravity.BOTTOM);
        LinearLayout.LayoutParams hrLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hrLp.topMargin = dp(8);
        heroRow.setLayoutParams(hrLp);

        LinearLayout balCol = new LinearLayout(this);
        balCol.setOrientation(LinearLayout.VERTICAL);
        heroBalance = text("0.0 tokens", 28, INK, true);
        balCol.addView(heroBalance);
        heroHeight = text("Bloque #0 · 2 tokens / 20 min", 12, MUTED, false);
        balCol.addView(heroHeight);
        heroRow.addView(balCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        hero.addView(heroRow);

        powerBtn = actionBtn("Conectar red + VPN", ACCENT, INK);
        powerBtn.setOnClickListener(v -> toggleNode());
        LinearLayout.LayoutParams pLp = marginTop(16);
        hero.addView(powerBtn, pLp);
        page.addView(hero);

        // 2x2 metrics grid
        LinearLayout r1 = rowGap(10);
        LinearLayout cPeers = metricCard("Peers cifrados");
        metricPeers = (TextView) cPeers.getChildAt(1);
        LinearLayout cDomains = metricCard("Enlaces .chain");
        metricDomains = (TextView) cDomains.getChildAt(1);
        r1.addView(cPeers, halfLp(0, 5));
        r1.addView(cDomains, halfLp(5, 0));
        page.addView(r1, marginTop(12));

        LinearLayout r2 = rowGap(10);
        LinearLayout cMine = metricCard("Mineria");
        metricMining = (TextView) cMine.getChildAt(1);
        metricMiningSub = text("20 min por bloque", 11, MUTED, false);
        cMine.addView(metricMiningSub);
        LinearLayout cVps = metricCard("Rol VPS");
        metricVps = (TextView) cVps.getChildAt(1);
        r2.addView(cMine, halfLp(0, 5));
        r2.addView(cVps, halfLp(5, 0));
        page.addView(r2, marginTop(10));

        // Segmented mode selector
        LinearLayout segWrap = card(dp(12));
        segWrap.addView(text("MODO DE OPERACION", 10, MUTED, true));
        LinearLayout seg = new LinearLayout(this);
        seg.setOrientation(LinearLayout.HORIZONTAL);
        seg.setPadding(dp(3), dp(3), dp(3), dp(3));
        seg.setBackground(pill(BG, BORDER, 10));
        String[] modeLabels = {"Auto", "Ligero", "Minero"};
        String[] modeKeys = {HybridModePolicy.MODE_AUTO, HybridModePolicy.MODE_LIGHT, HybridModePolicy.MODE_FULL};
        for (int i = 0; i < 3; i++) {
            final String mk = modeKeys[i];
            TextView sb = text(modeLabels[i], 13, MUTED, true);
            sb.setGravity(Gravity.CENTER);
            sb.setPadding(dp(6), dp(9), dp(6), dp(9));
            sb.setOnClickListener(v -> applyMode(mk));
            segBtns[i] = sb;
            seg.addView(sb, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        }
        segWrap.addView(seg, marginTop(8));
        page.addView(segWrap, marginTop(12));

        // Single clean status footnote
        statusFootnote = text("Listo para conectar.", 12, MUTED, false);
        statusFootnote.setSingleLine(true);
        statusFootnote.setEllipsize(TextUtils.TruncateAt.END);
        page.addView(statusFootnote, marginTop(12));

        sv.addView(page);
        return sv;
    }

    private View buildDomainsTab() {
        LinearLayout page = pageCol();

        // Top search + publish row
        LinearLayout topRow = new LinearLayout(this);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);

        domainSearch = new EditText(this);
        domainSearch.setHint("Buscar .chain...");
        domainSearch.setHintTextColor(MUTED);
        domainSearch.setTextColor(INK);
        domainSearch.setTextSize(14);
        domainSearch.setSingleLine(true);
        domainSearch.setPadding(dp(12), dp(10), dp(12), dp(10));
        domainSearch.setBackground(pill(SURFACE, BORDER, 10));
        domainSearch.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) {
                domainFilter = s.toString().trim().toLowerCase();
                domainPage = 0;
                lastDomainRenderSig = "";
                renderDomains();
            }
        });
        topRow.addView(domainSearch, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView pubBtn = actionBtn("+ Publicar", ACCENT, INK);
        pubBtn.setPadding(dp(14), dp(10), dp(14), dp(10));
        pubBtn.setTextSize(13);
        pubBtn.setOnClickListener(v -> showPublishDialog(null));
        LinearLayout.LayoutParams pubLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        pubLp.leftMargin = dp(8);
        topRow.addView(pubBtn, pubLp);
        page.addView(topRow);

        ScrollView listScroll = new ScrollView(this);
        domainListContainer = new LinearLayout(this);
        domainListContainer.setOrientation(LinearLayout.VERTICAL);
        listScroll.addView(domainListContainer);
        page.addView(listScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        ((LinearLayout.LayoutParams) listScroll.getLayoutParams()).topMargin = dp(10);

        // Pagination footer
        LinearLayout pager = pagerBar();
        domainPrevBtn = pagerBtn("‹ Anterior");
        domainPrevBtn.setOnClickListener(v -> {
            if (domainPage > 0) {
                domainPage--;
                lastDomainRenderSig = "";
                renderDomains();
            }
        });
        domainPageInfo = text("1 / 1", 12, MUTED, true);
        domainPageInfo.setGravity(Gravity.CENTER);
        domainNextBtn = pagerBtn("Siguiente ›");
        domainNextBtn.setOnClickListener(v -> {
            domainPage++;
            lastDomainRenderSig = "";
            renderDomains();
        });
        pager.addView(domainPrevBtn);
        pager.addView(domainPageInfo, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        pager.addView(domainNextBtn);
        page.addView(pager, marginTop(8));
        return page;
    }

    private View buildBlocksTab() {
        LinearLayout page = pageCol();

        blocksMeta = text("Bloques · 20 min / 2 tokens", 13, MUTED, true);
        page.addView(blocksMeta);

        ScrollView sv = new ScrollView(this);
        blockListContainer = new LinearLayout(this);
        blockListContainer.setOrientation(LinearLayout.VERTICAL);
        sv.addView(blockListContainer);
        LinearLayout.LayoutParams svLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        svLp.topMargin = dp(10);
        page.addView(sv, svLp);

        LinearLayout pager = pagerBar();
        blockPrevBtn = pagerBtn("‹ Recientes");
        blockPrevBtn.setOnClickListener(v -> {
            if (blockPage > 0) {
                blockPage--;
                lastBlockRenderSig = "";
                renderBlocks();
            }
        });
        blockPageInfo = text("1 / 1", 12, MUTED, true);
        blockPageInfo.setGravity(Gravity.CENTER);
        blockNextBtn = pagerBtn("Anteriores ›");
        blockNextBtn.setOnClickListener(v -> {
            blockPage++;
            lastBlockRenderSig = "";
            renderBlocks();
        });
        pager.addView(blockPrevBtn);
        pager.addView(blockPageInfo, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        pager.addView(blockNextBtn);
        page.addView(pager, marginTop(8));
        return page;
    }

    private View buildWalletTab() {
        ScrollView sv = new ScrollView(this);
        LinearLayout page = pageCol();

        LinearLayout idCard = card(dp(16));
        idCard.addView(text("IDENTIDAD DEL NODO", 10, MUTED, true));
        TextView nid = text(localWallet.nodeId, 15, INK, true);
        nid.setTypeface(Typeface.MONOSPACE);
        idCard.addView(nid, marginTop(6));
        TextView addr = text(localWallet.address, 12, MUTED, false);
        addr.setTypeface(Typeface.MONOSPACE);
        idCard.addView(addr, marginTop(4));
        TextView copyBtn = actionBtn("Copiar direccion wallet", SURFACE_ALT, INK);
        copyBtn.setOnClickListener(v -> copyText("wallet", localWallet.address, "Wallet copiada"));
        idCard.addView(copyBtn, marginTop(12));
        page.addView(idCard);

        LinearLayout secCard = card(dp(16));
        secCard.addView(text("CLAVE PRIVADA LOCAL", 10, MUTED, true));
        privKeyView = text("Oculta por seguridad.", 11, MUTED, false);
        privKeyView.setTypeface(Typeface.MONOSPACE);
        secCard.addView(privKeyView, marginTop(6));
        TextView privBtn = actionBtn("Mostrar / ocultar clave", DANGER_SOFT, Color.parseColor("#FCA5A5"));
        privBtn.setOnClickListener(v -> {
            showPrivKey = !showPrivKey;
            privKeyView.setText(showPrivKey ? localWallet.privateKey : "Oculta por seguridad.");
            privKeyView.setTextColor(showPrivKey ? Color.parseColor("#FCA5A5") : MUTED);
        });
        secCard.addView(privBtn, marginTop(10));
        page.addView(secCard, marginTop(12));

        LinearLayout toolsCard = card(dp(16));
        toolsCard.addView(text("CONEXION Y HERRAMIENTAS", 10, MUTED, true));
        TextView pairBtn = actionBtn("Emparejar token cifrado (chain://)", SURFACE_ALT, INK);
        pairBtn.setOnClickListener(v -> showPairingDialog());
        toolsCard.addView(pairBtn, marginTop(10));

        TextView portalBtn = actionBtn("Abrir visor local (127.0.0.1:4001)", SURFACE_ALT, INK);
        portalBtn.setOnClickListener(v -> {
            int port = MiChainVpnService.activeGatewayPort > 0 ? MiChainVpnService.activeGatewayPort : 4001;
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("http://127.0.0.1:" + port + "/")));
        });
        toolsCard.addView(portalBtn, marginTop(8));

        toolsCard.addView(text("Si Chrome no abre http://www.chain, desactiva 'DNS privado' en Ajustes -> Red de Android.",
                11, MUTED, false), marginTop(10));
        toolsCard.addView(text("Mi-Chain Android v1.0.8 · Solo TLS cifrado", 11, MUTED, false), marginTop(4));
        page.addView(toolsCard, marginTop(12));

        sv.addView(page);
        return sv;
    }

    private void showPublishDialog(String prefillName) {
        P2PNodeEngine eng = MiChainVpnService.activeEngine;
        if (!MiChainVpnService.isRunning || eng == null) {
            toast("Primero conecta el nodo en Inicio.");
            return;
        }

        ScrollView wrap = new ScrollView(this);
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(18), dp(10), dp(18), dp(10));
        wrap.addView(form);

        EditText nameIn = new EditText(this);
        nameIn.setHint("ej: movil.chain");
        nameIn.setSingleLine(true);
        if (prefillName != null) nameIn.setText(prefillName);
        form.addView(text("Dominio .chain", 12, MUTED, true));
        form.addView(nameIn);

        EditText titleIn = new EditText(this);
        titleIn.setHint("Titulo opcional");
        titleIn.setSingleLine(true);
        form.addView(text("Titulo", 12, MUTED, true), marginTop(8));
        form.addView(titleIn);

        EditText bodyIn = new EditText(this);
        bodyIn.setMinLines(5);
        bodyIn.setGravity(Gravity.TOP | Gravity.START);
        bodyIn.setText("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"></head><body style=\"background:#090c10;color:#f3f6fa;font-family:system-ui;padding:24px\"><h1>Hola desde mi movil</h1><p>Publicado y cifrado AES-256-GCM en Mi-Chain.</p></body></html>");
        form.addView(text("Contenido HTML o texto", 12, MUTED, true), marginTop(8));
        form.addView(bodyIn);

        Switch pubSwitch = new Switch(this);
        pubSwitch.setText("Publico (visible sin clave secreta)");
        pubSwitch.setChecked(true);
        form.addView(pubSwitch, marginTop(8));

        double bal = eng.chain.getBalance(eng.wallet.address);
        form.addView(text("Saldo actual: " + bal + " tokens (un registro cuesta ~0.05 tokens).", 11, MUTED, false), marginTop(6));

        new AlertDialog.Builder(this)
                .setTitle(prefillName != null ? "Actualizar " + prefillName : "Publicar enlace .chain")
                .setView(wrap)
                .setPositiveButton("Cifrar y enviar", (d, w) -> {
                    String n = nameIn.getText().toString().trim();
                    String t = titleIn.getText().toString().trim();
                    String b = bodyIn.getText().toString();
                    boolean pub = pubSwitch.isChecked();
                    new Thread(() -> {
                        try {
                            P2PNodeEngine.PublishResult r = eng.publishDomain(n, t, b, pub);
                            runOnUiThread(() -> {
                                String msg = r.txType + " enviado para " + r.name
                                        + " (gas: " + r.fee + ", peers: " + r.peersNotified + ")."
                                        + "\nSe confirmara en el siguiente bloque.";
                                new AlertDialog.Builder(this)
                                        .setTitle("Enlace en cola")
                                        .setMessage(pub ? msg : msg + "\n\nClave privada de lectura:\n" + r.encryptionKeyHex)
                                        .setPositiveButton("OK", null)
                                        .show();
                                lastDomainRenderSig = "";
                                renderAll();
                            });
                        } catch (Exception e) {
                            runOnUiThread(() -> toast(e.getMessage() != null ? e.getMessage() : "Error publicando"));
                        }
                    }, "mi-chain-publish").start();
                })
                .setNegativeButton("Cancelar", null)
                .show();
    }

    private void showPairingDialog() {
        EditText input = new EditText(this);
        input.setHint("chain://... o wss://...");
        input.setSingleLine(true);
        SharedPreferences p = getSharedPreferences(MiChainVpnService.PREFS_NAME, MODE_PRIVATE);
        String cur = p.getString(MiChainVpnService.KEY_PAIRING_TOKEN, "");
        if (cur.toLowerCase().startsWith("chain://") || cur.toLowerCase().startsWith("wss://")) {
            input.setText(cur);
        }
        new AlertDialog.Builder(this)
                .setTitle("Emparejar red cifrada")
                .setMessage("Solo se aceptan tokens chain:// o semillas TLS (wss://).")
                .setView(input)
                .setPositiveButton("Guardar", (d, w) -> {
                    String val = input.getText().toString().trim();
                    if (!val.isEmpty() && !val.toLowerCase().startsWith("chain://") && !val.toLowerCase().startsWith("wss://")) {
                        toast("Bloqueado: solo se permite chain:// o wss://");
                        return;
                    }
                    p.edit().putString(MiChainVpnService.KEY_PAIRING_TOKEN, val).apply();
                    if (MiChainVpnService.isRunning) launchService(MiChainVpnService.ACTION_RECONNECT);
                    toast("Configuracion guardada");
                })
                .setNegativeButton("Cancelar", null)
                .show();
    }

    private void toggleNode() {
        if (MiChainVpnService.isRunning) {
            startService(new Intent(this, MiChainVpnService.class).setAction(MiChainVpnService.ACTION_STOP));
            toast("Deteniendo nodo...");
            return;
        }
        Intent prep = VpnService.prepare(this);
        if (prep != null) startActivityForResult(prep, REQ_VPN);
        else launchService(MiChainVpnService.ACTION_START);
    }

    private void applyMode(String mode) {
        selectedMode = mode;
        getSharedPreferences(MiChainVpnService.PREFS_NAME, MODE_PRIVATE).edit()
                .putString(MiChainVpnService.KEY_HYBRID_MODE, mode).apply();
        updateSegmentUi();
        if (MiChainVpnService.isRunning) {
            launchService(MiChainVpnService.ACTION_RECONNECT);
        }
    }

    private void updateSegmentUi() {
        String[] keys = {HybridModePolicy.MODE_AUTO, HybridModePolicy.MODE_LIGHT, HybridModePolicy.MODE_FULL};
        for (int i = 0; i < 3; i++) {
            boolean active = keys[i].equals(selectedMode);
            segBtns[i].setBackground(pill(active ? SURFACE_ALT : Color.TRANSPARENT, active ? BORDER : Color.TRANSPARENT, 8));
            segBtns[i].setTextColor(active ? INK : MUTED);
        }
    }

    private void launchService(String action) {
        Intent start = new Intent(this, MiChainVpnService.class).setAction(action);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(start);
        else startService(start);
    }

    @SuppressWarnings("unchecked")
    private void renderAll() {
        updateSegmentUi();
        boolean running = MiChainVpnService.isRunning && MiChainVpnService.activeSnapshot != null;
        if (!running) {
            setDotColor(MUTED);
            modePill.setText("OFF");
            modePill.setTextColor(MUTED);
            heroStateLine.setText("Nodo desconectado");
            heroStateLine.setTextColor(MUTED);
            heroBalance.setText("0.0 tokens");
            heroHeight.setText("Pulsa Conectar para sincronizar");
            metricPeers.setText("0");
            metricDomains.setText("0");
            metricMining.setText("Inactiva");
            metricMiningSub.setText("20 min por bloque");
            metricVps.setText("Inactivo");
            statusFootnote.setText("Solo TLS cifrado · Auto-descubrimiento Wi-Fi.");
            powerBtn.setText("Conectar red + VPN");
            powerBtn.setBackground(pill(ACCENT, Color.TRANSPARENT, 10));
            if (activeTab == 1) renderDomains();
            if (activeTab == 2) renderBlocks();
            return;
        }

        Map<String, Object> snap = MiChainVpnService.activeSnapshot;
        Map<String, Object> mode = (Map<String, Object>) snap.get("mode");
        boolean mining = mode != null && Boolean.TRUE.equals(mode.get("miningAllowed"));
        String reasonRaw = mode != null ? String.valueOf(mode.get("reason")) : "";
        String mStateRaw = String.valueOf(snap.get("miningState"));
        String countdown = computeSmoothCountdown(snap);
        int batPct = snap.get("batteryPct") instanceof Number ? ((Number) snap.get("batteryPct")).intValue() : -1;
        String batStr = batPct >= 0 ? " " + batPct + "%" : "";

        setDotColor(mining ? GREEN : ACCENT);
        modePill.setText(mining ? "MINERO" : "LIGERO");
        modePill.setTextColor(mining ? GREEN : ACCENT);

        heroStateLine.setText(mining ? "Activo · Completo y minando" : "Activo · Modo ligero (.chain)");
        heroStateLine.setTextColor(mining ? GREEN : ACCENT);
        heroBalance.setText(snap.get("balance") + " tokens");
        heroHeight.setText("Bloque #" + snap.get("chainHeight") + " · prox #" + snap.get("nextBlockIndex") + " en " + countdown);

        metricPeers.setText(String.valueOf(snap.get("peerCount")));
        metricDomains.setText(String.valueOf(snap.get("publicDomainCount")));

        if ("hashing".equals(mStateRaw)) {
            metricMining.setText("Minando");
            metricMiningSub.setText(snap.get("hashRateHps") + " H/s");
        } else if ("waiting_interval".equals(mStateRaw)) {
            metricMining.setText("En espera");
            metricMiningSub.setText("Prox: " + countdown);
        } else if ("ready".equals(mStateRaw)) {
            metricMining.setText("Lista");
            metricMiningSub.setText("Bloque #" + snap.get("nextBlockIndex"));
        } else if ("configured_light".equals(reasonRaw)) {
            metricMining.setText("Pausada");
            metricMiningSub.setText("Solo Ligero");
        } else if ("mobile_on_battery".equals(reasonRaw)) {
            metricMining.setText("En espera");
            metricMiningSub.setText("Conecta cargador" + batStr);
        } else if ("mobile_metered_network".equals(reasonRaw)) {
            metricMining.setText("En espera");
            metricMiningSub.setText("Usa Wi-Fi");
        } else {
            metricMining.setText("Pausada");
            metricMiningSub.setText("Bateria/datos" + batStr);
        }

        Map<String, Object> vps = (Map<String, Object>) snap.get("vps");
        String vpsLabel = "En espera";
        if (vps != null) {
            String r = String.valueOf(vps.get("selfRole"));
            if ("PRIMARY_VPS".equals(r)) vpsLabel = "Primario #1/" + vps.get("poolSize");
            else if ("ROTATING_VPS".equals(r)) vpsLabel = "Turno #" + vps.get("selfRank") + "/" + vps.get("poolSize");
        }
        metricVps.setText(vpsLabel);
        statusFootnote.setText(String.valueOf(snap.get("lastEvent")));

        powerBtn.setText("Detener nodo + VPN");
        powerBtn.setBackground(pill(DANGER_SOFT, DANGER, 10));

        if (activeTab == 1) renderDomains();
        if (activeTab == 2) renderBlocks();
    }

    @SuppressWarnings("unchecked")
    private void renderDomains() {
        List<Map<String, Object>> all = new ArrayList<>();
        Map<String, Object> snap = MiChainVpnService.activeSnapshot;
        if (snap != null && snap.get("publicDomains") instanceof List) {
            for (Object o : (List<Object>) snap.get("publicDomains")) {
                if (!(o instanceof Map)) continue;
                Map<String, Object> d = (Map<String, Object>) o;
                String name = JsonCodec.getString(d, "name", "");
                if (!domainFilter.isEmpty() && !name.toLowerCase().contains(domainFilter)) continue;
                all.add(d);
            }
        }
        int totalPages = Math.max(1, (all.size() + DOMAINS_PER_PAGE - 1) / DOMAINS_PER_PAGE);
        if (domainPage >= totalPages) domainPage = totalPages - 1;
        int start = domainPage * DOMAINS_PER_PAGE;
        int end = Math.min(all.size(), start + DOMAINS_PER_PAGE);

        String sig = domainPage + ":" + totalPages + ":" + domainFilter + ":" + expandedDomain + ":" + all.size() + ":"
                + (snap != null ? snap.get("chainHeight") : 0);
        if (sig.equals(lastDomainRenderSig)) return;
        lastDomainRenderSig = sig;

        domainPageInfo.setText((domainPage + 1) + " / " + totalPages + " (" + all.size() + ")");
        domainPrevBtn.setTextColor(domainPage > 0 ? INK : BORDER);
        domainNextBtn.setTextColor(domainPage + 1 < totalPages ? INK : BORDER);

        domainListContainer.removeAllViews();
        if (all.isEmpty()) {
            LinearLayout empty = card(dp(18));
            empty.addView(text("Sin enlaces .chain todavia", 14, INK, true));
            empty.addView(text("Sincroniza con tu PC o pulsa + Publicar para crear tu propio enlace desde el movil.",
                    12, MUTED, false), marginTop(4));
            domainListContainer.addView(empty);
            return;
        }

        int port = MiChainVpnService.activeGatewayPort > 0 ? MiChainVpnService.activeGatewayPort : 4001;
        for (int i = start; i < end; i++) {
            Map<String, Object> d = all.get(i);
            String name = JsonCodec.getString(d, "name", "");
            long blk = JsonCodec.getLong(d, "blockIndex", 0L);
            String hash = JsonCodec.getString(d, "contentHash", "");
            String hShort = hash.length() > 14 ? hash.substring(0, 14) + "…" : hash;
            boolean isMine = JsonCodec.getBoolean(d, "isMine", false);
            boolean expanded = name.equals(expandedDomain);

            LinearLayout row = card(dp(12));
            LinearLayout head = new LinearLayout(this);
            head.setOrientation(LinearLayout.HORIZONTAL);
            head.setGravity(Gravity.CENTER_VERTICAL);
            TextView title = text(name, 15, INK, true);
            head.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            head.addView(text("#" + blk + (isMine ? " · tuyo" : "") + (expanded ? "  ▴" : "  ▾"), 12, MUTED, true));
            head.setOnClickListener(v -> {
                expandedDomain = expanded ? null : name;
                lastDomainRenderSig = "";
                renderDomains();
            });
            row.addView(head);

            if (expanded) {
                TextView meta = text("http://" + name + "/\n/ver/" + name + "  ·  " + hShort, 11, MUTED, false);
                meta.setTypeface(Typeface.MONOSPACE);
                row.addView(meta, marginTop(8));

                LinearLayout btns = rowGap(8);
                TextView openBtn = actionBtn("Abrir", ACCENT, INK);
                openBtn.setPadding(dp(10), dp(8), dp(10), dp(8));
                openBtn.setTextSize(12);
                openBtn.setOnClickListener(v ->
                        startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("http://" + name + "/"))));
                btns.addView(openBtn, halfLp(0, 4));

                if (isMine) {
                    TextView editBtn = actionBtn("Editar", SURFACE_ALT, INK);
                    editBtn.setPadding(dp(10), dp(8), dp(10), dp(8));
                    editBtn.setTextSize(12);
                    editBtn.setOnClickListener(v -> showPublishDialog(name));
                    btns.addView(editBtn, halfLp(4, 0));
                } else {
                    String baseName = name.endsWith(".chain") ? name.substring(0, name.length() - 6) : name;
                    String cmd = "chain-publica " + name + " --file \"$env:USERPROFILE\\Desktop\\" + baseName + ".html\"";
                    TextView copyBtn = actionBtn("Copiar cmd", SURFACE_ALT, INK);
                    copyBtn.setPadding(dp(10), dp(8), dp(10), dp(8));
                    copyBtn.setTextSize(12);
                    copyBtn.setOnClickListener(v -> copyText("cmd-" + name, cmd, "Comando copiado"));
                    btns.addView(copyBtn, halfLp(4, 0));
                }
                row.addView(btns, marginTop(10));
            }
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            rlp.bottomMargin = dp(8);
            domainListContainer.addView(row, rlp);
        }
    }

    private void renderBlocks() {
        P2PNodeEngine eng = MiChainVpnService.activeEngine;
        int totalBlocks = eng != null ? eng.chain.getHeaderHeight() + 1 : 1;
        int totalPages = Math.max(1, (totalBlocks + BLOCKS_PER_PAGE - 1) / BLOCKS_PER_PAGE);
        if (blockPage >= totalPages) blockPage = totalPages - 1;

        String countdown = MiChainVpnService.activeSnapshot != null
                ? computeSmoothCountdown(MiChainVpnService.activeSnapshot) : "listo ahora";
        blocksMeta.setText("Altura #" + (totalBlocks - 1) + "  ·  Prox bloque: " + countdown);

        String sig = blockPage + ":" + totalBlocks + ":" + expandedBlockIndex;
        if (sig.equals(lastBlockRenderSig)) return;
        lastBlockRenderSig = sig;

        blockPageInfo.setText((blockPage + 1) + " / " + totalPages);
        blockPrevBtn.setTextColor(blockPage > 0 ? INK : BORDER);
        blockNextBtn.setTextColor(blockPage + 1 < totalPages ? INK : BORDER);

        blockListContainer.removeAllViews();
        if (eng == null) {
            LinearLayout empty = card(dp(18));
            empty.addView(text("Conecta el nodo para explorar bloques.", 13, MUTED, false));
            blockListContainer.addView(empty);
            return;
        }

        List<Map<String, Object>> pageItems = eng.getBlocksPage(blockPage * BLOCKS_PER_PAGE, BLOCKS_PER_PAGE);
        SimpleDateFormat fmt = new SimpleDateFormat("HH:mm:ss", Locale.US);
        for (Map<String, Object> b : pageItems) {
            long idx = JsonCodec.getLong(b, "index", 0L);
            String hash = JsonCodec.getString(b, "hash", "");
            String hShort = hash.length() > 10 ? hash.substring(0, 10) + "…" : hash;
            String who = JsonCodec.getString(b, "minerLabel", "Otro nodo");
            long ts = JsonCodec.getLong(b, "timestamp", 0L);
            String timeStr = idx == 0L ? "Genesis" : fmt.format(new Date(ts));
            boolean expanded = idx == expandedBlockIndex;

            LinearLayout row = card(dp(12));
            LinearLayout head = new LinearLayout(this);
            head.setOrientation(LinearLayout.HORIZONTAL);
            head.setGravity(Gravity.CENTER_VERTICAL);

            TextView num = text("#" + idx, 14, INK, true);
            num.setTypeface(Typeface.MONOSPACE);
            head.addView(num, new LinearLayout.LayoutParams(dp(58), ViewGroup.LayoutParams.WRAP_CONTENT));
            head.addView(text(who, 13, "Tu movil".equals(who) ? GREEN : MUTED, false),
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            head.addView(text(timeStr + (expanded ? "  ▴" : "  ▾"), 11, MUTED, false));
            head.setOnClickListener(v -> {
                expandedBlockIndex = expanded ? -1L : idx;
                lastBlockRenderSig = "";
                renderBlocks();
            });
            row.addView(head);

            if (expanded) {
                TextView detail = text(
                        "Hash: " + hShort + "  ·  Tx: " + JsonCodec.getLong(b, "txCount", 0L)
                                + "\nNonce: " + JsonCodec.getLong(b, "nonce", 0L)
                                + "  ·  Dif: " + JsonCodec.getLong(b, "difficulty", 0L)
                                + "  ·  v" + JsonCodec.getLong(b, "headerVersion", 1L),
                        11, MUTED, false);
                detail.setTypeface(Typeface.MONOSPACE);
                row.addView(detail, marginTop(8));
            }
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            rlp.bottomMargin = dp(7);
            blockListContainer.addView(row, rlp);
        }
    }

    @SuppressWarnings("unchecked")
    private String computeSmoothCountdown(Map<String, Object> snap) {
        String countdown = String.valueOf(snap.get("nextBlockCountdown"));
        List<Object> recents = (List<Object>) snap.get("recentBlocks");
        if (recents != null && !recents.isEmpty() && recents.get(0) instanceof Map) {
            Map<String, Object> latest = (Map<String, Object>) recents.get(0);
            long idx = latest.get("index") instanceof Number ? ((Number) latest.get("index")).longValue() : 0L;
            long ts = latest.get("timestamp") instanceof Number ? ((Number) latest.get("timestamp")).longValue() : 0L;
            long interval = snap.get("blockIntervalMs") instanceof Number
                    ? ((Number) snap.get("blockIntervalMs")).longValue() : ChainCore.DEFAULT_BLOCK_INTERVAL_MS;
            if (idx >= 1L && interval > 0L) {
                return ChainCore.formatDurationMs(Math.max(0L, (ts + interval) - System.currentTimeMillis()));
            }
        }
        return countdown;
    }

    private void setDotColor(int color) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.OVAL);
        d.setColor(color);
        statusDot.setBackground(d);
    }

    private LinearLayout pageCol() {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.VERTICAL);
        ll.setPadding(dp(16), dp(14), dp(16), dp(14));
        return ll;
    }

    private LinearLayout card(int pad) {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.VERTICAL);
        ll.setPadding(pad, pad, pad, pad);
        ll.setBackground(pill(SURFACE, BORDER, 12));
        return ll;
    }

    private LinearLayout metricCard(String label) {
        LinearLayout c = card(dp(13));
        c.addView(text(label.toUpperCase(Locale.US), 10, MUTED, true));
        c.addView(text("—", 16, INK, true), marginTop(6));
        return c;
    }

    private LinearLayout pagerBar() {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.HORIZONTAL);
        ll.setGravity(Gravity.CENTER_VERTICAL);
        ll.setPadding(dp(8), dp(6), dp(8), dp(6));
        ll.setBackground(pill(SURFACE, BORDER, 10));
        return ll;
    }

    private TextView pagerBtn(String label) {
        TextView tv = text(label, 12, MUTED, true);
        tv.setPadding(dp(10), dp(6), dp(10), dp(6));
        return tv;
    }

    private TextView actionBtn(String label, int bgColor, int fgColor) {
        TextView tv = text(label, 14, fgColor, true);
        tv.setGravity(Gravity.CENTER);
        tv.setPadding(dp(14), dp(12), dp(14), dp(12));
        tv.setBackground(pill(bgColor, bgColor == SURFACE_ALT ? BORDER : Color.TRANSPARENT, 10));
        return tv;
    }

    private TextView text(String s, float sp, int color, boolean bold) {
        TextView tv = new TextView(this);
        tv.setText(s);
        tv.setTextSize(sp);
        tv.setTextColor(color);
        if (bold) tv.setTypeface(null, Typeface.BOLD);
        return tv;
    }

    private View divider() {
        View v = new View(this);
        v.setBackgroundColor(BORDER);
        v.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 1));
        return v;
    }

    private LinearLayout rowGap(int gapDp) {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.HORIZONTAL);
        return ll;
    }

    private LinearLayout.LayoutParams halfLp(int leftDp, int rightDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.leftMargin = dp(leftDp);
        lp.rightMargin = dp(rightDp);
        return lp;
    }

    private LinearLayout.LayoutParams marginTop(int topDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(topDp);
        return lp;
    }

    private GradientDrawable pill(int fill, int stroke, int radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(radiusDp));
        if (stroke != Color.TRANSPARENT) g.setStroke(1, stroke);
        return g;
    }

    private void copyText(String label, String value, String toastMsg) {
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText(label, value));
            toast(toastMsg);
        }
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }
}
