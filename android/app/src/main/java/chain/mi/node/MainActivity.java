package chain.mi.node;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.DocumentsContract;
import android.text.Editable;
import android.text.InputType;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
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

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Mi-Chain Android v1.0.11 — modern, paginated 4-tab obsidian console:
 * 1. Inicio: brand emblem, status hero, 2x2 metrics, async segmented mode switch, VPN toggle.
 * 2. Enlaces: separated "Mis enlaces" vs "Red .chain", multi-file folder linking & 1-tap sync.
 * 3. Bloques: cooperative active-miner payouts, pending queue, browser explorer & JSON download.
 * 4. Wallet: branded Level-H QR modal, balance summary, ECDSA TRANSFER, 4-column bank ledger.
 */
public final class MainActivity extends Activity {
    private static final int REQ_VPN = 101;
    private static final int REQ_NOTIF = 102;
    private static final int REQ_PICK_FILE = 103;
    private static final int REQ_PICK_FOLDER = 104;
    private static final int DOMAINS_PER_PAGE = 8;
    private static final int BLOCKS_PER_PAGE = 10;
    private static final int LEDGER_PER_PAGE = 8;
    private static final int MAX_SITE_FILE_BYTES = 512 * 1024;
    private static final String PREF_FOLDER_PREFIX = "site_folder_uri_";

    // Minimalist obsidian palette
    private static final int BG = Color.parseColor("#090C10");
    private static final int SURFACE = Color.parseColor("#121720");
    private static final int SURFACE_ALT = Color.parseColor("#18202C");
    private static final int BORDER = Color.parseColor("#222B3A");
    private static final int INK = Color.parseColor("#F3F6FA");
    private static final int MUTED = Color.parseColor("#7D889B");
    private static final int ACCENT = Color.parseColor("#3B82F6");
    private static final int GREEN = Color.parseColor("#22C55E");
    private static final int CYAN = Color.parseColor("#38BDF8");
    private static final int AMBER = Color.parseColor("#F59E0B");
    private static final int RED = Color.parseColor("#F87171");
    private static final int DANGER = Color.parseColor("#DC2626");
    private static final int DANGER_SOFT = Color.parseColor("#3B1418");
    private static final int AMBER_SOFT = Color.parseColor("#2E210C");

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

    // Enlaces widgets & split-view state (0 = Mis enlaces, 1 = Red .chain)
    private EditText domainSearch;
    private TextView domainTabMine;
    private TextView domainTabNetwork;
    private int domainSubTab = 0;
    private LinearLayout domainPendingBanner;
    private TextView domainPendingText;
    private LinearLayout domainListContainer;
    private TextView domainPageInfo;
    private TextView domainPrevBtn;
    private TextView domainNextBtn;
    private int domainPage = 0;
    private String domainFilter = "";
    private String expandedDomain = null;
    private String lastDomainRenderSig = "";

    // Active publish dialog fields (file & folder picker callbacks)
    private EditText activePublishBodyInput = null;
    private TextView activePublishPathLabel = null;
    private EditText activePublishNameInput = null;
    private Map<String, byte[]> activePublishFolderFiles = null;
    private Uri activePublishFolderUri = null;

    // Bloques widgets & pagination state
    private TextView blocksMeta;
    private LinearLayout blocksPendingBanner;
    private TextView blocksPendingText;
    private LinearLayout blockListContainer;
    private TextView blockPageInfo;
    private TextView blockPrevBtn;
    private TextView blockNextBtn;
    private int blockPage = 0;
    private long expandedBlockIndex = -1L;
    private String lastBlockRenderSig = "";

    // Wallet widgets & bank ledger state
    private TextView walletBalanceValue;
    private TextView walletPendingBadge;
    private TextView walletInValue;
    private TextView walletOutValue;
    private TextView walletGasValue;
    private LinearLayout ledgerRowsContainer;
    private TextView ledgerPageInfo;
    private TextView ledgerPrevBtn;
    private TextView ledgerNextBtn;
    private int ledgerPage = 0;
    private String lastLedgerRenderSig = "";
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
            return;
        }
        if (resultCode != RESULT_OK || data == null || data.getData() == null) return;
        if (requestCode == REQ_PICK_FILE) {
            loadPickedFileIntoEditor(data.getData());
        } else if (requestCode == REQ_PICK_FOLDER) {
            Uri treeUri = data.getData();
            try {
                getContentResolver().takePersistableUriPermission(
                        treeUri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } catch (Exception ignored) {
            }
            loadPickedFolderIntoDialog(treeUri);
        }
    }

    private void loadPickedFileIntoEditor(Uri uri) {
        EditText target = activePublishBodyInput;
        if (target == null) {
            toast("Abre de nuevo Publicar/Editar para cargar el archivo.");
            return;
        }
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) {
                toast("No se pudo abrir el archivo.");
                return;
            }
            byte[] bytes = readAllBounded(in, MAX_SITE_FILE_BYTES);
            String content = new String(bytes, StandardCharsets.UTF_8);
            activePublishFolderFiles = null;
            activePublishFolderUri = null;
            target.setText(content);
            if (activePublishPathLabel != null) {
                activePublishPathLabel.setText("Archivo cargado (" + bytes.length + " bytes)");
                activePublishPathLabel.setTextColor(CYAN);
            }
            toast("Archivo cargado (" + bytes.length + " bytes)");
        } catch (Exception e) {
            showErrorDialog("Error al leer archivo", e.getMessage() != null ? e.getMessage() : "No se pudo leer.");
        }
    }

    private void loadPickedFolderIntoDialog(Uri treeUri) {
        if (activePublishPathLabel != null) {
            activePublishPathLabel.setText("Leyendo carpeta seleccionada...");
            activePublishPathLabel.setTextColor(AMBER);
        }
        new Thread(() -> {
            try {
                Map<String, byte[]> files = readDocumentTreeFiles(treeUri);
                long total = 0L;
                for (byte[] b : files.values()) total += b.length;
                final long finalTotal = total;
                runOnUiThread(() -> {
                    activePublishFolderFiles = files;
                    activePublishFolderUri = treeUri;
                    if (activePublishPathLabel != null) {
                        activePublishPathLabel.setText("Carpeta lista: " + files.size() + " archivo(s) · "
                                + formatBytes(finalTotal) + " (respaldada cifrada en toda la red)");
                        activePublishPathLabel.setTextColor(GREEN);
                    }
                    if (activePublishBodyInput != null) {
                        StringBuilder preview = new StringBuilder();
                        preview.append("[MODO CARPETA: ").append(files.size()).append(" archivos]\n");
                        int shown = 0;
                        for (Map.Entry<String, byte[]> e : files.entrySet()) {
                            preview.append(" - ").append(e.getKey())
                                    .append(" (").append(formatBytes(e.getValue().length)).append(")\n");
                            if (++shown >= 12) {
                                if (files.size() > shown) {
                                    preview.append(" ... y ").append(files.size() - shown).append(" mas\n");
                                }
                                break;
                            }
                        }
                        activePublishBodyInput.setText(preview.toString());
                    }
                    toast("Carpeta vinculada: " + files.size() + " archivos");
                });
            } catch (Exception e) {
                runOnUiThread(() -> showErrorDialog("Error al leer carpeta",
                        e.getMessage() != null ? e.getMessage() : "No se pudo leer la carpeta."));
            }
        }, "mi-chain-read-folder").start();
    }

    private Map<String, byte[]> readDocumentTreeFiles(Uri treeUri) throws Exception {
        Map<String, byte[]> result = new LinkedHashMap<>();
        long[] totalBytes = new long[]{0L};
        String rootDocId = DocumentsContract.getTreeDocumentId(treeUri);
        walkDocumentTree(treeUri, rootDocId, "", result, totalBytes);
        if (result.isEmpty()) {
            throw new IllegalArgumentException("La carpeta seleccionada no contiene archivos validos.");
        }
        return result;
    }

    private void walkDocumentTree(Uri treeUri, String parentDocId, String relPrefix,
                                  Map<String, byte[]> out, long[] totalBytes) throws Exception {
        Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId);
        String[] cols = new String[]{
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE
        };
        try (Cursor c = getContentResolver().query(childrenUri, cols, null, null, null)) {
            if (c == null) return;
            while (c.moveToNext()) {
                String docId = c.getString(0);
                String name = c.getString(1);
                String mime = c.getString(2);
                if (name == null || name.isEmpty() || name.startsWith(".")) continue;
                String rel = relPrefix.isEmpty() ? name : (relPrefix + "/" + name);
                if (DocumentsContract.Document.MIME_TYPE_DIR.equals(mime)) {
                    walkDocumentTree(treeUri, docId, rel, out, totalBytes);
                } else {
                    String norm = P2PNodeEngine.normalizeSiteRelPath(rel);
                    if (norm == null) continue;
                    if (out.size() >= P2PNodeEngine.MAX_SITE_BUNDLE_FILES) {
                        throw new IllegalArgumentException("Maximo " + P2PNodeEngine.MAX_SITE_BUNDLE_FILES + " archivos por carpeta.");
                    }
                    Uri docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId);
                    try (InputStream in = getContentResolver().openInputStream(docUri)) {
                        if (in == null) continue;
                        int remaining = (int) Math.max(0L, P2PNodeEngine.MAX_SITE_BUNDLE_RAW_BYTES - totalBytes[0]);
                        byte[] bytes = readAllBounded(in, remaining);
                        totalBytes[0] += bytes.length;
                        out.put(norm, bytes);
                    }
                }
            }
        }
    }

    private static byte[] readAllBounded(InputStream in, int maxBytes) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int n;
        while ((n = in.read(buf)) >= 0) {
            total += n;
            if (total > maxBytes) {
                throw new IllegalArgumentException("Supera el limite de tamano (" + formatBytes(maxBytes) + ").");
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private void buildShell() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);

        // Compact single-line top bar with custom Mi-Chain Planet+Pickaxe+Bandwidth brand emblem
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(16), dp(20), dp(16), dp(12));

        ImageView logoImg = new ImageView(this);
        logoImg.setImageBitmap(BrandLogoRenderer.renderLogoBitmap(dp(30)));
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(30), dp(30));
        logoLp.rightMargin = dp(10);
        header.addView(logoImg, logoLp);

        TextView brand = text("Mi-Chain", 18, INK, true);
        header.addView(brand, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        statusDot = new View(this);
        GradientDrawable dotBg = new GradientDrawable();
        dotBg.setShape(GradientDrawable.OVAL);
        dotBg.setColor(MUTED);
        statusDot.setBackground(dotBg);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(8), dp(8));
        dotLp.rightMargin = dp(8);
        header.addView(statusDot, dotLp);

        modePill = text("OFF", 11, MUTED, true);
        modePill.setPadding(dp(10), dp(4), dp(10), dp(4));
        modePill.setBackground(pill(SURFACE_ALT, BORDER, 999));
        header.addView(modePill);
        root.addView(header);
        root.addView(divider());

        // Swappable page host
        FrameLayout contentHost = new FrameLayout(this);
        tabPages[0] = buildHomeTab();
        tabPages[1] = buildDomainsTab();
        tabPages[2] = buildBlocksTab();
        tabPages[3] = buildWalletTab();
        for (int i = 0; i < 4; i++) {
            tabPages[i].setVisibility(i == 0 ? View.VISIBLE : View.GONE);
            contentHost.addView(tabPages[i], new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        }
        root.addView(contentHost, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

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
        lastLedgerRenderSig = "";
        renderAll();
    }

    private View buildHomeTab() {
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        LinearLayout page = pageCol();

        LinearLayout hero = card(dp(18));
        heroStateLine = text("Nodo desconectado", 12, MUTED, true);
        hero.addView(heroStateLine);

        heroBalance = text("0.0 tokens", 28, INK, true);
        hero.addView(heroBalance, marginTop(8));
        heroHeight = text("Bloque #0 · 2 tokens repartidos entre mineros activos", 12, MUTED, false);
        hero.addView(heroHeight, marginTop(2));

        powerBtn = actionBtn("Conectar red + VPN", ACCENT, INK);
        powerBtn.setOnClickListener(v -> toggleNode());
        hero.addView(powerBtn, marginTop(16));
        page.addView(hero);

        LinearLayout r1 = row();
        LinearLayout cPeers = metricCard("Peers cifrados");
        metricPeers = (TextView) cPeers.getChildAt(1);
        LinearLayout cDomains = metricCard("Enlaces .chain");
        metricDomains = (TextView) cDomains.getChildAt(1);
        r1.addView(cPeers, halfLp(0, 5));
        r1.addView(cDomains, halfLp(5, 0));
        page.addView(r1, marginTop(12));

        LinearLayout r2 = row();
        LinearLayout cMine = metricCard("Mineria");
        metricMining = (TextView) cMine.getChildAt(1);
        metricMiningSub = text("Pago cooperativo / 20m", 11, MUTED, false);
        cMine.addView(metricMiningSub);
        LinearLayout cVps = metricCard("Rol VPS");
        metricVps = (TextView) cVps.getChildAt(1);
        r2.addView(cMine, halfLp(0, 5));
        r2.addView(cVps, halfLp(5, 0));
        page.addView(r2, marginTop(10));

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

        statusFootnote = text("Listo para conectar.", 12, MUTED, false);
        statusFootnote.setSingleLine(true);
        statusFootnote.setEllipsize(TextUtils.TruncateAt.END);
        page.addView(statusFootnote, marginTop(12));

        sv.addView(page);
        return sv;
    }

    private View buildDomainsTab() {
        LinearLayout page = pageCol();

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
                domainFilter = s.toString().trim().toLowerCase(Locale.US);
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

        // Clean 2-way separation: Mis enlaces vs Red .chain
        LinearLayout subSeg = new LinearLayout(this);
        subSeg.setOrientation(LinearLayout.HORIZONTAL);
        subSeg.setPadding(dp(3), dp(3), dp(3), dp(3));
        subSeg.setBackground(pill(SURFACE, BORDER, 10));
        domainTabMine = text("Mis enlaces (0)", 12, INK, true);
        domainTabMine.setGravity(Gravity.CENTER);
        domainTabMine.setPadding(dp(8), dp(8), dp(8), dp(8));
        domainTabMine.setOnClickListener(v -> {
            domainSubTab = 0;
            domainPage = 0;
            expandedDomain = null;
            lastDomainRenderSig = "";
            renderDomains();
        });
        domainTabNetwork = text("Red .chain (0)", 12, MUTED, true);
        domainTabNetwork.setGravity(Gravity.CENTER);
        domainTabNetwork.setPadding(dp(8), dp(8), dp(8), dp(8));
        domainTabNetwork.setOnClickListener(v -> {
            domainSubTab = 1;
            domainPage = 0;
            expandedDomain = null;
            lastDomainRenderSig = "";
            renderDomains();
        });
        subSeg.addView(domainTabMine, wLp(1f));
        subSeg.addView(domainTabNetwork, wLp(1f));
        page.addView(subSeg, marginTop(8));

        domainPendingBanner = new LinearLayout(this);
        domainPendingBanner.setOrientation(LinearLayout.VERTICAL);
        domainPendingBanner.setPadding(dp(12), dp(9), dp(12), dp(9));
        domainPendingBanner.setBackground(pill(AMBER_SOFT, AMBER, 10));
        domainPendingBanner.setVisibility(View.GONE);
        domainPendingText = text("", 12, Color.parseColor("#FDE68A"), false);
        domainPendingBanner.addView(domainPendingText);
        page.addView(domainPendingBanner, marginTop(8));

        ScrollView listScroll = new ScrollView(this);
        domainListContainer = new LinearLayout(this);
        domainListContainer.setOrientation(LinearLayout.VERTICAL);
        listScroll.addView(domainListContainer);
        LinearLayout.LayoutParams lLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        lLp.topMargin = dp(10);
        page.addView(listScroll, lLp);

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

        blocksMeta = text("Bloques · 20 min / 2 tokens cooperativos", 13, MUTED, true);
        page.addView(blocksMeta);

        LinearLayout tools = row();
        TextView viewWebBtn = actionBtn("Ver en navegador", SURFACE_ALT, INK);
        viewWebBtn.setTextSize(12);
        viewWebBtn.setPadding(dp(10), dp(9), dp(10), dp(9));
        viewWebBtn.setOnClickListener(v -> openLocalUrl("/blocks"));
        TextView dlJsonBtn = actionBtn("Descargar JSON", SURFACE_ALT, INK);
        dlJsonBtn.setTextSize(12);
        dlJsonBtn.setPadding(dp(10), dp(9), dp(10), dp(9));
        dlJsonBtn.setOnClickListener(v -> openLocalUrl("/blocks.json"));
        tools.addView(viewWebBtn, halfLp(0, 4));
        tools.addView(dlJsonBtn, halfLp(4, 0));
        page.addView(tools, marginTop(8));

        blocksPendingBanner = new LinearLayout(this);
        blocksPendingBanner.setOrientation(LinearLayout.VERTICAL);
        blocksPendingBanner.setPadding(dp(12), dp(9), dp(12), dp(9));
        blocksPendingBanner.setBackground(pill(AMBER_SOFT, AMBER, 10));
        blocksPendingBanner.setVisibility(View.GONE);
        blocksPendingText = text("", 12, Color.parseColor("#FDE68A"), false);
        blocksPendingBanner.addView(blocksPendingText);
        page.addView(blocksPendingBanner, marginTop(8));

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

        // Balance + bank summary card
        LinearLayout balCard = card(dp(16));
        LinearLayout balTop = row();
        balTop.setGravity(Gravity.CENTER_VERTICAL);
        balTop.addView(text("SALDO DISPONIBLE", 10, MUTED, true),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        walletPendingBadge = text("", 10, Color.parseColor("#FDE68A"), true);
        walletPendingBadge.setPadding(dp(8), dp(3), dp(8), dp(3));
        walletPendingBadge.setBackground(pill(AMBER_SOFT, AMBER, 999));
        walletPendingBadge.setVisibility(View.GONE);
        balTop.addView(walletPendingBadge);
        balCard.addView(balTop);

        walletBalanceValue = text("0.0 tokens", 26, INK, true);
        balCard.addView(walletBalanceValue, marginTop(6));

        LinearLayout summaryRow = row();
        LinearLayout inBox = miniStat("Entro", "+0", GREEN);
        walletInValue = (TextView) inBox.getChildAt(1);
        LinearLayout outBox = miniStat("Salio", "0", RED);
        walletOutValue = (TextView) outBox.getChildAt(1);
        LinearLayout gasBox = miniStat("Gas", "0", AMBER);
        walletGasValue = (TextView) gasBox.getChildAt(1);
        summaryRow.addView(inBox, thirdLp(0, 3));
        summaryRow.addView(outBox, thirdLp(3, 3));
        summaryRow.addView(gasBox, thirdLp(3, 0));
        balCard.addView(summaryRow, marginTop(12));

        LinearLayout actRow = row();
        TextView sendBtn = actionBtn("Enviar", ACCENT, INK);
        sendBtn.setTextSize(13);
        sendBtn.setPadding(dp(8), dp(10), dp(8), dp(10));
        sendBtn.setOnClickListener(v -> showTransferDialog());

        TextView qrBtn = actionBtn("QR Wallet", SURFACE_ALT, INK);
        qrBtn.setTextSize(13);
        qrBtn.setPadding(dp(8), dp(10), dp(8), dp(10));
        qrBtn.setOnClickListener(v -> showWalletQrDialog());

        TextView copyBtn = actionBtn("Copiar", SURFACE_ALT, INK);
        copyBtn.setTextSize(13);
        copyBtn.setPadding(dp(8), dp(10), dp(8), dp(10));
        copyBtn.setOnClickListener(v -> copyText("wallet", localWallet.address, "Wallet copiada"));

        actRow.addView(sendBtn, thirdLp(0, 3));
        actRow.addView(qrBtn, thirdLp(3, 3));
        actRow.addView(copyBtn, thirdLp(3, 0));
        balCard.addView(actRow, marginTop(12));
        page.addView(balCard);

        // Bank-style 4-column ledger card
        LinearLayout ledCard = card(dp(12));
        ledCard.addView(text("MOVIMIENTOS", 10, MUTED, true));

        LinearLayout hdr = row();
        hdr.setPadding(dp(2), dp(8), dp(2), dp(6));
        hdr.addView(colText("TIPO / HORA", 9, MUTED, true, Gravity.START), wLp(1.15f));
        hdr.addView(colText("DETALLE", 9, MUTED, true, Gravity.START), wLp(1.25f));
        hdr.addView(colText("ESTADO / GAS", 9, MUTED, true, Gravity.START), wLp(1.05f));
        hdr.addView(colText("MONTO", 9, MUTED, true, Gravity.END), wLp(0.95f));
        ledCard.addView(hdr);
        ledCard.addView(divider());

        ledgerRowsContainer = new LinearLayout(this);
        ledgerRowsContainer.setOrientation(LinearLayout.VERTICAL);
        ledCard.addView(ledgerRowsContainer);

        LinearLayout ledPager = row();
        ledPager.setGravity(Gravity.CENTER_VERTICAL);
        ledPager.setPadding(dp(0), dp(8), dp(0), dp(0));
        ledgerPrevBtn = pagerBtn("‹ Anterior");
        ledgerPrevBtn.setOnClickListener(v -> {
            if (ledgerPage > 0) {
                ledgerPage--;
                lastLedgerRenderSig = "";
                renderWalletLedger();
            }
        });
        ledgerPageInfo = text("1 / 1", 11, MUTED, true);
        ledgerPageInfo.setGravity(Gravity.CENTER);
        ledgerNextBtn = pagerBtn("Siguiente ›");
        ledgerNextBtn.setOnClickListener(v -> {
            ledgerPage++;
            lastLedgerRenderSig = "";
            renderWalletLedger();
        });
        ledPager.addView(ledgerPrevBtn);
        ledPager.addView(ledgerPageInfo, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        ledPager.addView(ledgerNextBtn);
        ledCard.addView(ledPager);
        page.addView(ledCard, marginTop(12));

        // Compact identity + security + tools card
        LinearLayout idCard = card(dp(14));
        idCard.addView(text("IDENTIDAD Y SEGURIDAD", 10, MUTED, true));
        TextView nid = text(localWallet.nodeId, 13, INK, true);
        nid.setTypeface(Typeface.MONOSPACE);
        idCard.addView(nid, marginTop(6));
        TextView addr = text(localWallet.address, 10, MUTED, false);
        addr.setTypeface(Typeface.MONOSPACE);
        idCard.addView(addr, marginTop(2));

        privKeyView = text("Clave privada oculta.", 10, MUTED, false);
        privKeyView.setTypeface(Typeface.MONOSPACE);
        idCard.addView(privKeyView, marginTop(8));
        TextView privBtn = actionBtn("Mostrar / ocultar clave privada", DANGER_SOFT, Color.parseColor("#FCA5A5"));
        privBtn.setTextSize(12);
        privBtn.setPadding(dp(10), dp(9), dp(10), dp(9));
        privBtn.setOnClickListener(v -> {
            showPrivKey = !showPrivKey;
            privKeyView.setText(showPrivKey ? localWallet.privateKey : "Clave privada oculta.");
            privKeyView.setTextColor(showPrivKey ? Color.parseColor("#FCA5A5") : MUTED);
        });
        idCard.addView(privBtn, marginTop(6));

        TextView pairBtn = actionBtn("Emparejar token cifrado (chain://)", SURFACE_ALT, INK);
        pairBtn.setTextSize(12);
        pairBtn.setPadding(dp(10), dp(9), dp(10), dp(9));
        pairBtn.setOnClickListener(v -> showPairingDialog());
        idCard.addView(pairBtn, marginTop(8));

        TextView portalBtn = actionBtn("Abrir visor local (127.0.0.1:4001)", SURFACE_ALT, INK);
        portalBtn.setTextSize(12);
        portalBtn.setPadding(dp(10), dp(9), dp(10), dp(9));
        portalBtn.setOnClickListener(v -> openLocalUrl("/"));
        idCard.addView(portalBtn, marginTop(8));

        idCard.addView(text("Si Chrome no abre http://www.chain, desactiva 'DNS privado' en Ajustes -> Red de Android.",
                11, MUTED, false), marginTop(8));
        idCard.addView(text("Mi-Chain Android v1.0.11 · Solo TLS cifrado", 11, MUTED, false), marginTop(4));
        page.addView(idCard, marginTop(12));

        sv.addView(page);
        return sv;
    }

    private void showWalletQrDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        box.setPadding(dp(20), dp(16), dp(20), dp(12));

        Bitmap qrBmp = BrandLogoRenderer.renderWalletQrBitmap(localWallet.address, dp(250));
        ImageView qrView = new ImageView(this);
        qrView.setImageBitmap(qrBmp);
        qrView.setPadding(dp(8), dp(8), dp(8), dp(8));
        qrView.setBackground(pill(Color.WHITE, BORDER, 14));
        box.addView(qrView, new LinearLayout.LayoutParams(dp(256), dp(256)));

        TextView addrTv = text(localWallet.address, 11, INK, false);
        addrTv.setTypeface(Typeface.MONOSPACE);
        addrTv.setGravity(Gravity.CENTER);
        box.addView(addrTv, marginTop(12));

        TextView legend = text("↑ subida cifrada (verde) · ↓ bajada cifrada (cyan) · QR nivel H (30%)", 10, MUTED, false);
        legend.setGravity(Gravity.CENTER);
        box.addView(legend, marginTop(6));

        darkDialog()
                .setTitle("QR de tu Wallet")
                .setView(box)
                .setPositiveButton("Copiar direccion", (d, w) ->
                        copyText("wallet", localWallet.address, "Wallet copiada"))
                .setNegativeButton("Cerrar", null)
                .show();
    }

    private void showTransferDialog() {
        P2PNodeEngine eng = MiChainVpnService.activeEngine;
        if (!MiChainVpnService.isRunning || eng == null) {
            showErrorDialog("Nodo desconectado", "Primero conecta el nodo en la pestana Inicio.");
            return;
        }
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(18), dp(10), dp(18), dp(10));

        EditText toIn = styledInput("Direccion wallet destino (40 hex)");
        form.addView(text("Destino", 12, MUTED, true));
        form.addView(toIn, marginTop(4));

        EditText amtIn = styledInput("ej: 1.5");
        amtIn.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL);
        form.addView(text("Monto (tokens)", 12, MUTED, true), marginTop(10));
        form.addView(amtIn, marginTop(4));

        EditText noteIn = styledInput("Concepto opcional");
        form.addView(text("Nota (opcional)", 12, MUTED, true), marginTop(10));
        form.addView(noteIn, marginTop(4));

        double bal = eng.chain.getBalance(eng.wallet.address);
        form.addView(text("Saldo confirmado: " + formatCoin(bal) + " tokens · Gas aprox: ~0.04",
                11, MUTED, false), marginTop(8));

        darkDialog()
                .setTitle("Enviar tokens")
                .setView(form)
                .setPositiveButton("Firmar y enviar", (d, w) -> {
                    String to = toIn.getText().toString().trim();
                    String amtRaw = amtIn.getText().toString().trim().replace(',', '.');
                    String note = noteIn.getText().toString().trim();
                    double amt;
                    try {
                        amt = Double.parseDouble(amtRaw);
                    } catch (NumberFormatException nfe) {
                        showErrorDialog("Monto invalido", "Escribe un numero valido mayor a 0.");
                        return;
                    }
                    new Thread(() -> {
                        try {
                            P2PNodeEngine.TransferResult r = eng.sendTransfer(to, amt, note);
                            runOnUiThread(() -> {
                                lastLedgerRenderSig = "";
                                lastBlockRenderSig = "";
                                renderAll();
                                darkDialog()
                                        .setTitle("Transferencia en cola")
                                        .setMessage("Envio: -" + formatCoin(r.amount) + " tokens\nGas: " + formatCoin(r.fee)
                                                + "\nPeers notificados: " + r.peersNotified
                                                + "\n\nSe confirmara en el proximo bloque (20 min).")
                                        .setPositiveButton("OK", null)
                                        .show();
                            });
                        } catch (Exception e) {
                            runOnUiThread(() -> showErrorDialog("No se pudo transferir",
                                    e.getMessage() != null ? e.getMessage() : "Error enviando TRANSFER."));
                        }
                    }, "mi-chain-transfer").start();
                })
                .setNegativeButton("Cancelar", null)
                .show();
    }

    private void showPublishDialog(String prefillName) {
        P2PNodeEngine eng = MiChainVpnService.activeEngine;
        if (!MiChainVpnService.isRunning || eng == null) {
            showErrorDialog("Nodo desconectado", "Primero conecta el nodo en la pestana Inicio.");
            return;
        }

        activePublishFolderFiles = null;
        activePublishFolderUri = null;

        ScrollView wrap = new ScrollView(this);
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(18), dp(10), dp(18), dp(10));
        wrap.addView(form);

        EditText nameIn = styledInput("ej: mi-tienda.chain");
        if (prefillName != null) nameIn.setText(prefillName);
        form.addView(text("Dominio .chain", 12, MUTED, true));
        form.addView(nameIn, marginTop(4));

        EditText titleIn = styledInput("Titulo opcional");
        form.addView(text("Titulo", 12, MUTED, true), marginTop(8));
        form.addView(titleIn, marginTop(4));

        LinearLayout pickRow = row();
        TextView folderBtn = actionBtn("Elegir carpeta", ACCENT, INK);
        folderBtn.setTextSize(12);
        folderBtn.setPadding(dp(8), dp(9), dp(8), dp(9));
        folderBtn.setOnClickListener(v -> {
            Intent pickTree = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
            pickTree.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
            startActivityForResult(pickTree, REQ_PICK_FOLDER);
        });
        TextView fileBtn = actionBtn("Elegir archivo", SURFACE_ALT, INK);
        fileBtn.setTextSize(12);
        fileBtn.setPadding(dp(8), dp(9), dp(8), dp(9));
        fileBtn.setOnClickListener(v -> {
            Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            pick.addCategory(Intent.CATEGORY_OPENABLE);
            pick.setType("*/*");
            pick.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{"text/html", "text/plain", "application/json", "text/css"});
            startActivityForResult(pick, REQ_PICK_FILE);
        });
        pickRow.addView(folderBtn, halfLp(0, 4));
        pickRow.addView(fileBtn, halfLp(4, 0));
        form.addView(pickRow, marginTop(10));

        String existingFolderStr = prefillName != null ? getSavedFolderUriString(prefillName) : null;
        TextView pathInfo = text(
                existingFolderStr != null
                        ? "Carpeta vinculada guardada (pulsa Elegir carpeta para cambiar o Sincronizar en la lista)"
                        : "Puedes vincular una carpeta completa (HTML, CSS, PNG/SVG, JSON hasta 5 MB / 200 archivos).",
                10, existingFolderStr != null ? GREEN : MUTED, false);
        form.addView(pathInfo, marginTop(6));

        EditText bodyIn = styledInput("HTML o texto...");
        bodyIn.setSingleLine(false);
        bodyIn.setMinLines(4);
        bodyIn.setGravity(Gravity.TOP | Gravity.START);
        String existingLocal = prefillName != null ? readLocalSiteDraft(prefillName) : null;
        bodyIn.setText(existingLocal != null ? existingLocal
                : "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"></head><body style=\"background:#090c10;color:#f3f6fa;font-family:system-ui;padding:24px\"><h1>Hola desde mi movil</h1><p>Publicado y cifrado AES-256-GCM en Mi-Chain.</p></body></html>");
        form.addView(text("Vista previa / editor directo", 11, MUTED, true), marginTop(8));
        form.addView(bodyIn, marginTop(4));

        Switch pubSwitch = new Switch(this);
        pubSwitch.setText("Publico (todos los nodos lo respaldan y pueden abrirlo)");
        pubSwitch.setTextColor(INK);
        pubSwitch.setChecked(true);
        form.addView(pubSwitch, marginTop(8));

        double bal = eng.chain.getBalance(eng.wallet.address);
        form.addView(text("Saldo actual: " + formatCoin(bal) + " tokens · Gas aprox ~0.06",
                11, MUTED, false), marginTop(6));

        activePublishBodyInput = bodyIn;
        activePublishPathLabel = pathInfo;
        activePublishNameInput = nameIn;

        AlertDialog dlg = darkDialog()
                .setTitle(prefillName != null ? "Actualizar " + prefillName : "Publicar enlace / carpeta .chain")
                .setView(wrap)
                .setPositiveButton("Cifrar y enviar", (d, w) -> {
                    String n = nameIn.getText().toString().trim();
                    String t = titleIn.getText().toString().trim();
                    String b = bodyIn.getText().toString();
                    boolean pub = pubSwitch.isChecked();
                    Map<String, byte[]> folderSnap = activePublishFolderFiles;
                    Uri folderUriSnap = activePublishFolderUri;
                    new Thread(() -> {
                        try {
                            P2PNodeEngine.PublishResult r;
                            if (folderSnap != null && !folderSnap.isEmpty()) {
                                r = eng.publishSiteFolder(n, t, folderSnap, pub);
                                if (folderUriSnap != null) saveFolderUriForDomain(r.name, folderUriSnap);
                            } else {
                                r = eng.publishDomain(n, t, b, pub);
                                saveLocalSiteDraft(r.name, b);
                            }
                            runOnUiThread(() -> {
                                String extra = (folderSnap != null && !folderSnap.isEmpty())
                                        ? ("\nCarpeta empaquetada: " + folderSnap.size() + " archivo(s) cifrados AES-256-GCM")
                                        : "";
                                String msg = r.txType + " enviado para " + r.name
                                        + extra
                                        + "\nGas: " + formatCoin(r.fee)
                                        + "\nPeers notificados: " + r.peersNotified
                                        + "\n\nEstado: EN COLA para el proximo bloque (20 min).";
                                darkDialog()
                                        .setTitle("Enlace en cola")
                                        .setMessage(pub ? msg : msg + "\n\nClave privada de lectura:\n" + r.encryptionKeyHex)
                                        .setPositiveButton("OK", null)
                                        .show();
                                domainSubTab = 0;
                                lastDomainRenderSig = "";
                                lastBlockRenderSig = "";
                                lastLedgerRenderSig = "";
                                renderAll();
                            });
                        } catch (Exception e) {
                            runOnUiThread(() -> showErrorDialog("No se pudo publicar",
                                    e.getMessage() != null ? e.getMessage() : "Error publicando enlace."));
                        }
                    }, "mi-chain-publish").start();
                })
                .setNegativeButton("Cancelar", null)
                .create();
        dlg.setOnDismissListener(di -> {
            activePublishBodyInput = null;
            activePublishPathLabel = null;
            activePublishNameInput = null;
            activePublishFolderFiles = null;
            activePublishFolderUri = null;
        });
        dlg.show();
    }

    private void syncLinkedFolderNow(String domainName) {
        P2PNodeEngine eng = MiChainVpnService.activeEngine;
        if (!MiChainVpnService.isRunning || eng == null) {
            showErrorDialog("Nodo desconectado", "Conecta el nodo primero.");
            return;
        }
        String uriStr = getSavedFolderUriString(domainName);
        if (uriStr == null) {
            showPublishDialog(domainName);
            return;
        }
        toast("Cifrando y sincronizando carpeta...");
        new Thread(() -> {
            try {
                Map<String, byte[]> files = readDocumentTreeFiles(Uri.parse(uriStr));
                P2PNodeEngine.PublishResult r = eng.publishSiteFolder(domainName, "", files, true);
                runOnUiThread(() -> {
                    lastDomainRenderSig = "";
                    lastBlockRenderSig = "";
                    lastLedgerRenderSig = "";
                    renderAll();
                    darkDialog()
                            .setTitle("Carpeta sincronizada")
                            .setMessage(r.name + " actualizado con " + files.size() + " archivo(s).\nGas: "
                                    + formatCoin(r.fee) + "\nPeers notificados: " + r.peersNotified
                                    + "\n\nQueda en cola para el siguiente bloque.")
                            .setPositiveButton("OK", null)
                            .show();
                });
            } catch (Exception e) {
                runOnUiThread(() -> showErrorDialog("Error sincronizando carpeta",
                        e.getMessage() != null ? e.getMessage() : "Vuelve a vincular la carpeta desde Editar."));
            }
        }, "mi-chain-folder-sync").start();
    }

    private void saveFolderUriForDomain(String domainName, Uri uri) {
        if (domainName == null || uri == null) return;
        getSharedPreferences(MiChainVpnService.PREFS_NAME, MODE_PRIVATE).edit()
                .putString(PREF_FOLDER_PREFIX + domainName.trim().toLowerCase(Locale.US), uri.toString())
                .apply();
    }

    private String getSavedFolderUriString(String domainName) {
        if (domainName == null) return null;
        return getSharedPreferences(MiChainVpnService.PREFS_NAME, MODE_PRIVATE)
                .getString(PREF_FOLDER_PREFIX + domainName.trim().toLowerCase(Locale.US), null);
    }

    private File getDomainSiteFile(String rawName) {
        String norm = (rawName == null || rawName.trim().isEmpty()) ? "mi-web.chain" : rawName.trim().toLowerCase(Locale.US);
        if (!norm.contains(".")) norm = norm + ".chain";
        String safe = norm.replaceAll("[^a-z0-9._-]", "_");
        File base = getExternalFilesDir(null);
        if (base == null) base = getFilesDir();
        return new File(new File(new File(base, "sites"), safe), "index.html");
    }

    private void saveLocalSiteDraft(String domainName, String content) {
        try {
            File target = getDomainSiteFile(domainName);
            File parent = target.getParentFile();
            if (parent != null && !parent.exists()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            try (FileOutputStream out = new FileOutputStream(target)) {
                out.write(content.getBytes(StandardCharsets.UTF_8));
            }
        } catch (Exception ignored) {
        }
    }

    private String readLocalSiteDraft(String domainName) {
        try {
            File f = getDomainSiteFile(domainName);
            if (!f.isFile() || f.length() > MAX_SITE_FILE_BYTES) return null;
            try (FileInputStream in = new FileInputStream(f)) {
                return new String(readAllBounded(in, MAX_SITE_FILE_BYTES), StandardCharsets.UTF_8);
            }
        } catch (Exception ignored) {
            return null;
        }
    }

    private void showPairingDialog() {
        EditText input = styledInput("chain://... o wss://...");
        SharedPreferences p = getSharedPreferences(MiChainVpnService.PREFS_NAME, MODE_PRIVATE);
        String cur = p.getString(MiChainVpnService.KEY_PAIRING_TOKEN, "");
        if (cur.toLowerCase(Locale.US).startsWith("chain://") || cur.toLowerCase(Locale.US).startsWith("wss://")) {
            input.setText(cur);
        }
        LinearLayout box = new LinearLayout(this);
        box.setPadding(dp(18), dp(10), dp(18), dp(4));
        box.addView(input, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        darkDialog()
                .setTitle("Emparejar red cifrada")
                .setMessage("Solo se aceptan tokens chain:// o semillas TLS (wss://).")
                .setView(box)
                .setPositiveButton("Guardar", (d, w) -> {
                    String val = input.getText().toString().trim();
                    String low = val.toLowerCase(Locale.US);
                    if (!val.isEmpty() && !low.startsWith("chain://") && !low.startsWith("wss://")) {
                        showErrorDialog("Token bloqueado", "Solo se permite chain:// o wss:// cifrado.");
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
            launchService(MiChainVpnService.ACTION_SET_MODE);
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

    private void openLocalUrl(String path) {
        int port = MiChainVpnService.activeGatewayPort > 0 ? MiChainVpnService.activeGatewayPort : 4001;
        startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("http://127.0.0.1:" + port + path)));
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
            metricMiningSub.setText("Pago cooperativo / 20m");
            metricVps.setText("Inactivo");
            statusFootnote.setText("Solo TLS cifrado · Auto-descubrimiento Wi-Fi.");
            powerBtn.setText("Conectar red + VPN");
            powerBtn.setBackground(pill(ACCENT, Color.TRANSPARENT, 10));
            if (activeTab == 1) renderDomains();
            if (activeTab == 2) renderBlocks();
            if (activeTab == 3) renderWalletLedger();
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
        if (activeTab == 3) renderWalletLedger();
    }

    @SuppressWarnings("unchecked")
    private void renderDomains() {
        List<Map<String, Object>> mineList = new ArrayList<>();
        List<Map<String, Object>> netList = new ArrayList<>();
        Map<String, Object> snap = MiChainVpnService.activeSnapshot;

        List<String> pendingNames = new ArrayList<>();
        if (snap != null && snap.get("pendingTransactions") instanceof List) {
            for (Object o : (List<Object>) snap.get("pendingTransactions")) {
                if (!(o instanceof Map)) continue;
                Map<String, Object> tx = (Map<String, Object>) o;
                String n = JsonCodec.getString(tx, "name", "");
                if (!n.isEmpty()) pendingNames.add(n);
            }
        }
        if (pendingNames.isEmpty()) {
            domainPendingBanner.setVisibility(View.GONE);
        } else {
            domainPendingBanner.setVisibility(View.VISIBLE);
            domainPendingText.setText("En cola para el siguiente bloque: " + TextUtils.join(", ", pendingNames));
        }

        if (snap != null && snap.get("publicDomains") instanceof List) {
            for (Object o : (List<Object>) snap.get("publicDomains")) {
                if (!(o instanceof Map)) continue;
                Map<String, Object> d = (Map<String, Object>) o;
                String name = JsonCodec.getString(d, "name", "");
                if (!domainFilter.isEmpty() && !name.toLowerCase(Locale.US).contains(domainFilter)) continue;
                if (JsonCodec.getBoolean(d, "isMine", false)) mineList.add(d);
                else netList.add(d);
            }
        }

        domainTabMine.setText("Mis enlaces (" + mineList.size() + ")");
        domainTabNetwork.setText("Red .chain (" + netList.size() + ")");
        domainTabMine.setBackground(pill(domainSubTab == 0 ? SURFACE_ALT : Color.TRANSPARENT,
                domainSubTab == 0 ? BORDER : Color.TRANSPARENT, 8));
        domainTabMine.setTextColor(domainSubTab == 0 ? INK : MUTED);
        domainTabNetwork.setBackground(pill(domainSubTab == 1 ? SURFACE_ALT : Color.TRANSPARENT,
                domainSubTab == 1 ? BORDER : Color.TRANSPARENT, 8));
        domainTabNetwork.setTextColor(domainSubTab == 1 ? INK : MUTED);

        List<Map<String, Object>> activeList = domainSubTab == 0 ? mineList : netList;
        int totalPages = Math.max(1, (activeList.size() + DOMAINS_PER_PAGE - 1) / DOMAINS_PER_PAGE);
        if (domainPage >= totalPages) domainPage = totalPages - 1;
        int start = domainPage * DOMAINS_PER_PAGE;
        int end = Math.min(activeList.size(), start + DOMAINS_PER_PAGE);

        String sig = domainSubTab + ":" + domainPage + ":" + totalPages + ":" + domainFilter + ":" + expandedDomain
                + ":" + mineList.size() + ":" + netList.size() + ":" + pendingNames.size()
                + ":" + (snap != null ? snap.get("chainHeight") : 0);
        if (sig.equals(lastDomainRenderSig)) return;
        lastDomainRenderSig = sig;

        domainPageInfo.setText((domainPage + 1) + " / " + totalPages + " (" + activeList.size() + ")");
        domainPrevBtn.setTextColor(domainPage > 0 ? INK : BORDER);
        domainNextBtn.setTextColor(domainPage + 1 < totalPages ? INK : BORDER);

        domainListContainer.removeAllViews();
        if (activeList.isEmpty()) {
            LinearLayout empty = card(dp(18));
            if (domainSubTab == 0) {
                empty.addView(text("Aun no tienes enlaces creados aqui", 14, INK, true));
                empty.addView(text("Pulsa + Publicar para crear un dominio .chain o vincular una carpeta (HTML, imagenes, JSON) respaldada en toda la red.",
                        12, MUTED, false), marginTop(4));
            } else {
                empty.addView(text("Sin enlaces de otros nodos todavia", 14, INK, true));
                empty.addView(text("Cuando sincronices con tu PC u otros nodos activos apareceran aqui.",
                        12, MUTED, false), marginTop(4));
            }
            domainListContainer.addView(empty);
            return;
        }

        for (int i = start; i < end; i++) {
            Map<String, Object> d = activeList.get(i);
            String name = JsonCodec.getString(d, "name", "");
            long blk = JsonCodec.getLong(d, "blockIndex", 0L);
            String hash = JsonCodec.getString(d, "contentHash", "");
            String hShort = hash.length() > 14 ? hash.substring(0, 14) + "…" : hash;
            boolean isMine = JsonCodec.getBoolean(d, "isMine", false);
            boolean hasFolder = getSavedFolderUriString(name) != null;
            boolean expanded = name.equals(expandedDomain);

            LinearLayout rowCard = card(dp(12));
            LinearLayout head = row();
            head.setGravity(Gravity.CENTER_VERTICAL);
            head.addView(text(name, 15, INK, true),
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            String tag = "#" + blk + (hasFolder ? " · carpeta" : "") + (expanded ? "  ▴" : "  ▾");
            head.addView(text(tag, 12, hasFolder ? GREEN : MUTED, true));
            head.setOnClickListener(v -> {
                expandedDomain = expanded ? null : name;
                lastDomainRenderSig = "";
                renderDomains();
            });
            rowCard.addView(head);

            if (expanded) {
                TextView meta = text("http://" + name + "/  ·  " + hShort
                        + (hasFolder ? "\nCarpeta vinculada: sincroniza en 1 toque cuando cambies archivos." : ""),
                        11, MUTED, false);
                meta.setTypeface(Typeface.MONOSPACE);
                rowCard.addView(meta, marginTop(8));

                LinearLayout btns = row();
                TextView openBtn = actionBtn("Abrir", ACCENT, INK);
                openBtn.setPadding(dp(8), dp(8), dp(8), dp(8));
                openBtn.setTextSize(12);
                openBtn.setOnClickListener(v ->
                        startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("http://" + name + "/"))));
                btns.addView(openBtn, thirdLp(0, 3));

                if (isMine) {
                    TextView syncBtn = actionBtn(hasFolder ? "Sincronizar" : "Vincular carpeta", SURFACE_ALT, hasFolder ? GREEN : INK);
                    syncBtn.setPadding(dp(8), dp(8), dp(8), dp(8));
                    syncBtn.setTextSize(12);
                    syncBtn.setOnClickListener(v -> syncLinkedFolderNow(name));
                    btns.addView(syncBtn, thirdLp(3, 3));

                    TextView editBtn = actionBtn("Editar", SURFACE_ALT, INK);
                    editBtn.setPadding(dp(8), dp(8), dp(8), dp(8));
                    editBtn.setTextSize(12);
                    editBtn.setOnClickListener(v -> showPublishDialog(name));
                    btns.addView(editBtn, thirdLp(3, 0));
                } else {
                    String baseName = name.endsWith(".chain") ? name.substring(0, name.length() - 6) : name;
                    String cmd = "chain-publica " + name + " --dir \"$env:USERPROFILE\\Desktop\\" + baseName + "\"";
                    TextView copyBtn = actionBtn("Copiar cmd PC", SURFACE_ALT, INK);
                    copyBtn.setPadding(dp(8), dp(8), dp(8), dp(8));
                    copyBtn.setTextSize(12);
                    copyBtn.setOnClickListener(v -> copyText("cmd-" + name, cmd, "Comando copiado"));
                    btns.addView(copyBtn, halfLp(3, 0));
                }
                rowCard.addView(btns, marginTop(10));
            }
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            rlp.bottomMargin = dp(8);
            domainListContainer.addView(rowCard, rlp);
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

        int pendCount = eng != null ? eng.chain.getPendingCount() : 0;
        if (pendCount > 0) {
            blocksPendingBanner.setVisibility(View.VISIBLE);
            blocksPendingText.setText("En cola para el siguiente bloque: " + pendCount + " transaccion(es).");
        } else {
            blocksPendingBanner.setVisibility(View.GONE);
        }

        String sig = blockPage + ":" + totalBlocks + ":" + expandedBlockIndex + ":" + pendCount;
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
            String prev = JsonCodec.getString(b, "previousHash", "");
            String mrk = JsonCodec.getString(b, "merkleRoot", "");
            String who = JsonCodec.getString(b, "minerLabel", "Otro nodo");
            long ts = JsonCodec.getLong(b, "timestamp", 0L);
            String timeStr = idx == 0L ? "Genesis" : fmt.format(new Date(ts));
            boolean expanded = idx == expandedBlockIndex;

            LinearLayout rowCard = card(dp(12));
            LinearLayout head = row();
            head.setGravity(Gravity.CENTER_VERTICAL);

            TextView num = text("#" + idx, 14, INK, true);
            num.setTypeface(Typeface.MONOSPACE);
            head.addView(num, new LinearLayout.LayoutParams(dp(58), ViewGroup.LayoutParams.WRAP_CONTENT));
            head.addView(text(who, 13, who.startsWith("Tu movil") ? GREEN : MUTED, false),
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            head.addView(text(timeStr + (expanded ? "  ▴" : "  ▾"), 11, MUTED, false));
            head.setOnClickListener(v -> {
                expandedBlockIndex = expanded ? -1L : idx;
                lastBlockRenderSig = "";
                renderBlocks();
            });
            rowCard.addView(head);

            if (expanded) {
                TextView detail = text(
                        "Hash: " + shortHash(hash, 16) + "\nPrev: " + shortHash(prev, 16)
                                + "\nMerkle: " + shortHash(mrk, 16)
                                + "\nTx: " + JsonCodec.getLong(b, "txCount", 0L)
                                + " · Nonce: " + JsonCodec.getLong(b, "nonce", 0L)
                                + " · Dif: " + JsonCodec.getLong(b, "difficulty", 0L),
                        10, MUTED, false);
                detail.setTypeface(Typeface.MONOSPACE);
                rowCard.addView(detail, marginTop(8));
            }
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            rlp.bottomMargin = dp(7);
            blockListContainer.addView(rowCard, rlp);
        }
    }

    @SuppressWarnings("unchecked")
    private void renderWalletLedger() {
        P2PNodeEngine eng = MiChainVpnService.activeEngine;
        if (eng == null) {
            walletBalanceValue.setText("0.0 tokens");
            walletInValue.setText("+0");
            walletOutValue.setText("0");
            walletGasValue.setText("0");
            walletPendingBadge.setVisibility(View.GONE);
            if (!"offline".equals(lastLedgerRenderSig)) {
                lastLedgerRenderSig = "offline";
                ledgerRowsContainer.removeAllViews();
                ledgerRowsContainer.addView(text("Conecta el nodo para cargar tu saldo y movimientos.", 12, MUTED, false), marginTop(10));
            }
            return;
        }

        Map<String, Object> ledger = eng.getWalletLedger();
        double bal = JsonCodec.getDouble(ledger, "balance", 0.0);
        double inTot = JsonCodec.getDouble(ledger, "incomingTotal", 0.0);
        double outTot = JsonCodec.getDouble(ledger, "outgoingTotal", 0.0);
        double gasTot = JsonCodec.getDouble(ledger, "gasTotal", 0.0);
        long pendCnt = JsonCodec.getLong(ledger, "pendingCount", 0L);
        List<Object> entries = (List<Object>) ledger.get("entries");
        if (entries == null) entries = new ArrayList<>();

        int totalPages = Math.max(1, (entries.size() + LEDGER_PER_PAGE - 1) / LEDGER_PER_PAGE);
        if (ledgerPage >= totalPages) ledgerPage = totalPages - 1;
        int start = ledgerPage * LEDGER_PER_PAGE;
        int end = Math.min(entries.size(), start + LEDGER_PER_PAGE);

        String sig = bal + ":" + inTot + ":" + outTot + ":" + gasTot + ":" + pendCnt + ":" + entries.size() + ":" + ledgerPage;
        if (sig.equals(lastLedgerRenderSig)) return;
        lastLedgerRenderSig = sig;

        walletBalanceValue.setText(formatCoin(bal) + " tokens");
        walletInValue.setText("+" + formatCoin(inTot));
        walletOutValue.setText(outTot > 0 ? ("-" + formatCoin(outTot)) : "0");
        walletGasValue.setText(gasTot > 0 ? ("-" + formatCoin(gasTot)) : "0");
        if (pendCnt > 0) {
            walletPendingBadge.setVisibility(View.VISIBLE);
            walletPendingBadge.setText(pendCnt + " en cola");
        } else {
            walletPendingBadge.setVisibility(View.GONE);
        }

        ledgerPageInfo.setText((ledgerPage + 1) + " / " + totalPages + " (" + entries.size() + ")");
        ledgerPrevBtn.setTextColor(ledgerPage > 0 ? INK : BORDER);
        ledgerNextBtn.setTextColor(ledgerPage + 1 < totalPages ? INK : BORDER);

        ledgerRowsContainer.removeAllViews();
        if (entries.isEmpty()) {
            ledgerRowsContainer.addView(text("Aun sin movimientos. Cuando mines (o participes como minero activo) apareceran aqui.",
                    12, MUTED, false), marginTop(10));
            return;
        }

        SimpleDateFormat fmt = new SimpleDateFormat("dd/MM HH:mm", Locale.US);
        for (int i = start; i < end; i++) {
            Map<String, Object> e = (Map<String, Object>) entries.get(i);
            String kind = JsonCodec.getString(e, "kind", "");
            String detail = JsonCodec.getString(e, "detail", "-");
            String status = JsonCodec.getString(e, "status", "");
            double fee = JsonCodec.getDouble(e, "fee", 0.0);
            double delta = JsonCodec.getDouble(e, "delta", 0.0);
            long ts = JsonCodec.getLong(e, "timestamp", 0L);
            String tsStr = ts > 0 ? fmt.format(new Date(ts)) : "-";

            boolean pending = "En cola".equals(status);
            int deltaColor = delta > 0 ? GREEN : (("Registro".equals(kind) || "Actualizo".equals(kind)) ? AMBER : RED);
            String deltaStr = (delta > 0 ? "+" : "") + formatCoin(delta);

            LinearLayout tr = row();
            tr.setGravity(Gravity.CENTER_VERTICAL);
            tr.setPadding(dp(2), dp(8), dp(2), dp(8));

            LinearLayout c1 = new LinearLayout(this);
            c1.setOrientation(LinearLayout.VERTICAL);
            c1.addView(text(kind, 11, INK, true));
            c1.addView(text(tsStr, 9, MUTED, false));
            tr.addView(c1, wLp(1.15f));

            TextView c2 = text(detail, 11, MUTED, false);
            c2.setMaxLines(2);
            c2.setEllipsize(TextUtils.TruncateAt.END);
            tr.addView(c2, wLp(1.25f));

            LinearLayout c3 = new LinearLayout(this);
            c3.setOrientation(LinearLayout.VERTICAL);
            c3.addView(text(status, 10, pending ? AMBER : GREEN, true));
            if (fee > 0) c3.addView(text("gas " + formatCoin(fee), 9, MUTED, false));
            tr.addView(c3, wLp(1.05f));

            TextView c4 = colText(deltaStr, 11, deltaColor, true, Gravity.END);
            c4.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            tr.addView(c4, wLp(0.95f));

            ledgerRowsContainer.addView(tr);
            if (i + 1 < end) ledgerRowsContainer.addView(divider());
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

    private AlertDialog.Builder darkDialog() {
        return new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert);
    }

    private void showErrorDialog(String title, String message) {
        darkDialog().setTitle(title).setMessage(message).setPositiveButton("OK", null).show();
    }

    private EditText styledInput(String hint) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setHintTextColor(MUTED);
        et.setTextColor(INK);
        et.setTextSize(13);
        et.setSingleLine(true);
        et.setPadding(dp(10), dp(9), dp(10), dp(9));
        et.setBackground(pill(BG, BORDER, 8));
        return et;
    }

    private static String shortHash(String s, int n) {
        if (s == null || s.isEmpty()) return "-";
        return s.length() > n ? s.substring(0, n) + "…" : s;
    }

    private static String formatCoin(double v) {
        double r = ChainCore.roundCoins(v);
        if (r == Math.rint(r)) return String.format(Locale.US, "%.1f", r);
        String s = String.format(Locale.US, "%.8f", r).replaceAll("0+$", "");
        return s.endsWith(".") ? s + "0" : s;
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024L) return bytes + " B";
        if (bytes < 1024L * 1024L) return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
        return String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0));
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

    private LinearLayout miniStat(String label, String val, int color) {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.VERTICAL);
        ll.setPadding(dp(8), dp(7), dp(8), dp(7));
        ll.setBackground(pill(BG, BORDER, 8));
        ll.addView(text(label.toUpperCase(Locale.US), 9, MUTED, true));
        TextView tv = text(val, 12, color, true);
        tv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        ll.addView(tv, marginTop(2));
        return ll;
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

    private TextView colText(String s, float sp, int color, boolean bold, int gravity) {
        TextView tv = text(s, sp, color, bold);
        tv.setGravity(gravity);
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

    private LinearLayout row() {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.HORIZONTAL);
        return ll;
    }

    private LinearLayout.LayoutParams wLp(float weight) {
        return new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, weight);
    }

    private LinearLayout.LayoutParams halfLp(int leftDp, int rightDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.leftMargin = dp(leftDp);
        lp.rightMargin = dp(rightDp);
        return lp;
    }

    private LinearLayout.LayoutParams thirdLp(int leftDp, int rightDp) {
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
