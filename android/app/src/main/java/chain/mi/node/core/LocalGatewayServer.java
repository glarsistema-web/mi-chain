package chain.mi.node.core;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Isolated loopback-only HTTP/1.1 gateway (127.0.0.1) serving a mobile-friendly
 * zero-JS Spanish portal with live cadence/countdown, mining state, P2P diagnostics,
 * Merkle-verified .chain directory, and recent block sequence.
 */
public final class LocalGatewayServer {
    private static final String CSP_VIEWER =
            "default-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; "
                    + "frame-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; "
                    + "img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; media-src 'self' data:; sandbox";
    private static final String CSP_PORTAL =
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    private final P2PNodeEngine engine;
    private final int preferredPort;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private volatile ServerSocket serverSocket;
    private volatile int boundPort = 0;
    private ExecutorService pool;

    public LocalGatewayServer(P2PNodeEngine engine, int preferredPort) {
        this.engine = engine;
        this.preferredPort = preferredPort;
    }

    public int start() throws IOException {
        if (!running.compareAndSet(false, true)) return boundPort;
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        ServerSocket ss;
        try {
            ss = new ServerSocket(preferredPort, 32, loopback);
        } catch (IOException busy) {
            ss = new ServerSocket(0, 32, loopback);
        }
        this.serverSocket = ss;
        this.boundPort = ss.getLocalPort();
        this.pool = Executors.newFixedThreadPool(8);
        Thread acceptThread = new Thread(this::acceptLoop, "mi-chain-gateway");
        acceptThread.setDaemon(true);
        acceptThread.start();
        return boundPort;
    }

    public int getPort() {
        return boundPort;
    }

    public void stop() {
        if (!running.compareAndSet(true, false)) return;
        try {
            ServerSocket ss = serverSocket;
            if (ss != null) ss.close();
        } catch (Exception ignored) {
        }
        if (pool != null) pool.shutdownNow();
    }

    private void acceptLoop() {
        while (running.get()) {
            try {
                Socket s = serverSocket.accept();
                pool.execute(() -> handleClient(s));
            } catch (IOException e) {
                if (!running.get()) break;
            }
        }
    }

    private void handleClient(Socket sock) {
        try (Socket s = sock) {
            s.setSoTimeout(10_000);
            InputStream in = new BufferedInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();

            String headerBlock = readHeaders(in);
            if (headerBlock == null) return;
            String[] lines = headerBlock.split("\r\n");
            if (lines.length == 0) return;
            String[] req = lines[0].split(" ");
            if (req.length < 2) {
                sendText(out, 400, "Bad Request", "text/plain; charset=utf-8", "Solicitud invalida", CSP_PORTAL);
                return;
            }
            String method = req[0].toUpperCase();
            String rawTarget = req[1];
            Map<String, String> headers = new LinkedHashMap<>();
            int contentLength = 0;
            for (int i = 1; i < lines.length; i++) {
                int c = lines[i].indexOf(':');
                if (c > 0) {
                    String k = lines[i].substring(0, c).trim().toLowerCase();
                    String v = lines[i].substring(c + 1).trim();
                    headers.put(k, v);
                    if ("content-length".equals(k)) {
                        try {
                            contentLength = Math.min(Integer.parseInt(v), 65536);
                        } catch (NumberFormatException ignored) {
                        }
                    }
                }
            }
            byte[] body = contentLength > 0 ? readExact(in, contentLength) : new byte[0];

            String hostHeader = headers.getOrDefault("host", "").toLowerCase();
            String hostNoPort = stripPort(hostHeader);
            boolean isChainHost = hostNoPort.endsWith(".chain");
            boolean isLoopbackHost = "127.0.0.1".equals(hostNoPort) || "localhost".equals(hostNoPort) || hostNoPort.isEmpty();

            String path = rawTarget;
            String query = "";
            int qIdx = rawTarget.indexOf('?');
            if (qIdx >= 0) {
                path = rawTarget.substring(0, qIdx);
                query = rawTarget.substring(qIdx + 1);
            }

            if (isChainHost) {
                if (!"GET".equals(method) && !"HEAD".equals(method)) {
                    sendText(out, 405, "Method Not Allowed", "text/plain; charset=utf-8", "Solo lectura", CSP_PORTAL);
                    return;
                }
                String subPath = (path != null && path.length() > 1) ? URLDecoder.decode(path.substring(1), "UTF-8") : "";
                serveChainDomain(out, hostNoPort, subPath, null, "HEAD".equals(method), null);
                return;
            }

            if (!isLoopbackHost) {
                sendText(out, 403, "Forbidden", "text/plain; charset=utf-8", "Host no permitido", CSP_PORTAL);
                return;
            }

            if ("/health".equals(path) && ("GET".equals(method) || "HEAD".equals(method))) {
                Map<String, Object> h = JsonCodec.obj();
                h.put("ok", true);
                h.put("height", (long) engine.chain.getHeaderHeight());
                h.put("peers", (long) engine.getHandshakedPeerCount());
                sendJson(out, 200, "OK", h);
                return;
            }
            if ("/status".equals(path) && "GET".equals(method)) {
                sendJson(out, 200, "OK", engine.getStatusSnapshot());
                return;
            }
            if ("/mode".equals(path) && "GET".equals(method)) {
                sendJson(out, 200, "OK", engine.getModeStatus().toMap());
                return;
            }
            if ("/mode".equals(path) && "POST".equals(method)) {
                Map<String, Object> b = JsonCodec.parseObject(new String(body, StandardCharsets.UTF_8));
                Boolean chg = b.containsKey("charging") ? JsonCodec.getBoolean(b, "charging", false) : null;
                String net = JsonCodec.getString(b, "networkType", null);
                String prof = JsonCodec.getString(b, "profile", null);
                String cfg = JsonCodec.getString(b, "mode", JsonCodec.getString(b, "configuredMode", null));
                sendJson(out, 200, "OK", engine.updateHybridState(prof, cfg, chg, net).toMap());
                return;
            }
            if ("/dns".equals(path) && "GET".equals(method)) {
                List<Object> domains = new ArrayList<>();
                for (Map<String, Object> rec : engine.chain.listPublicDomains()) {
                    Map<String, Object> d = JsonCodec.obj();
                    d.put("name", rec.get("name"));
                    d.put("contentHash", rec.get("contentHash"));
                    d.put("blockIndex", rec.get("blockIndex"));
                    d.put("url", "/ver/" + rec.get("name"));
                    domains.add(d);
                }
                Map<String, Object> outJson = JsonCodec.obj();
                outJson.put("chainHeight", (long) engine.chain.getHeaderHeight());
                outJson.put("domains", domains);
                sendJson(out, 200, "OK", outJson);
                return;
            }
            if (path.startsWith("/dns/") && "GET".equals(method)) {
                String name = path.substring("/dns/".length()).trim().toLowerCase();
                Map<String, Object> rec = engine.resolveNameRecord(name);
                if (rec == null) {
                    Map<String, Object> nf = JsonCodec.obj();
                    nf.put("error", "NOT_FOUND");
                    sendJson(out, 404, "Not Found", nf);
                    return;
                }
                Map<String, Object> safe = JsonCodec.obj();
                safe.put("name", rec.get("name"));
                safe.put("contentHash", rec.get("contentHash"));
                safe.put("blockIndex", rec.get("blockIndex"));
                safe.put("isPublic", JsonCodec.getBoolean(rec, "isPublic", false));
                sendJson(out, 200, "OK", safe);
                return;
            }
            if (path.startsWith("/ver/") && ("GET".equals(method) || "HEAD".equals(method))) {
                String after = path.substring("/ver/".length());
                int slashIdx = after.indexOf('/');
                String name;
                String subPath;
                boolean hasSlash = slashIdx >= 0;
                if (hasSlash) {
                    name = URLDecoder.decode(after.substring(0, slashIdx), "UTF-8").trim().toLowerCase();
                    subPath = URLDecoder.decode(after.substring(slashIdx + 1), "UTF-8");
                } else {
                    name = URLDecoder.decode(after, "UTF-8").trim().toLowerCase();
                    subPath = "";
                }
                String key = parseQueryParam(query, "key");
                String redirectSlash = hasSlash ? null : ("/ver/" + name + "/" + (query.isEmpty() ? "" : ("?" + query)));
                serveChainDomain(out, name, subPath, key, "HEAD".equals(method), redirectSlash);
                return;
            }
            if ("/blocks.json".equals(path) && ("GET".equals(method) || "HEAD".equals(method))) {
                byte[] jsonBytes = JsonCodec.stringify(engine.chain.getExportBlocksDoc()).getBytes(StandardCharsets.UTF_8);
                sendDownload(out, "application/json; charset=utf-8", "mi-chain-blocks.json", jsonBytes, "HEAD".equals(method));
                return;
            }
            if ("/blocks".equals(path) && ("GET".equals(method) || "HEAD".equals(method))) {
                int page = 0;
                String pRaw = parseQueryParam(query, "page");
                if (pRaw != null) {
                    try {
                        page = Math.max(0, Integer.parseInt(pRaw));
                    } catch (NumberFormatException ignored) {
                    }
                }
                String html = buildBlocksExplorerHtml(page);
                sendBytes(out, 200, "OK", "text/html; charset=utf-8",
                        html.getBytes(StandardCharsets.UTF_8), CSP_PORTAL, "HEAD".equals(method));
                return;
            }
            if (path.startsWith("/api/block/") && "GET".equals(method)) {
                String idxRaw = path.substring("/api/block/".length()).trim();
                try {
                    int idx = Integer.parseInt(idxRaw);
                    Map<String, Object> blk = engine.chain.getFullBlock(idx);
                    if (blk == null) blk = engine.chain.getHeader(idx);
                    if (blk == null) {
                        Map<String, Object> nf = JsonCodec.obj();
                        nf.put("error", "NOT_FOUND");
                        sendJson(out, 404, "Not Found", nf);
                    } else {
                        sendJson(out, 200, "OK", blk);
                    }
                } catch (NumberFormatException nfe) {
                    Map<String, Object> bad = JsonCodec.obj();
                    bad.put("error", "INVALID_INDEX");
                    sendJson(out, 400, "Bad Request", bad);
                }
                return;
            }
            if ("/".equals(path) && ("GET".equals(method) || "HEAD".equals(method))) {
                String html = buildPortalHtml();
                sendBytes(out, 200, "OK", "text/html; charset=utf-8",
                        html.getBytes(StandardCharsets.UTF_8), CSP_PORTAL, "HEAD".equals(method));
                return;
            }
            sendText(out, 404, "Not Found", "text/plain; charset=utf-8", "No encontrado", CSP_PORTAL);
        } catch (Exception ignored) {
        }
    }

    private void serveChainDomain(OutputStream out, String name, String subPath, String keyHex,
                                  boolean headOnly, String redirectSlashTo) throws IOException {
        try {
            P2PNodeEngine.ResolvedContent rc = engine.fetchDomainAsset(name, subPath, keyHex);
            if (rc == null) {
                sendText(out, 404, "Not Found", "text/plain; charset=utf-8",
                        "Recurso .chain no encontrado: " + name + (subPath == null || subPath.isEmpty() ? "" : "/" + subPath), CSP_PORTAL);
                return;
            }
            if (rc.isSiteBundle && redirectSlashTo != null) {
                String hdr = "HTTP/1.1 302 Found\r\nLocation: " + redirectSlashTo
                        + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                out.write(hdr.getBytes(StandardCharsets.US_ASCII));
                out.flush();
                return;
            }
            sendBytes(out, 200, "OK", rc.contentType, rc.data, CSP_VIEWER, headOnly, rc.fallbackPrevious);
        } catch (SecurityException se) {
            sendText(out, 403, "Forbidden", "text/plain; charset=utf-8",
                    "Este dominio .chain es privado y requiere ?key= local.", CSP_PORTAL);
        } catch (Exception e) {
            sendText(out, 502, "Bad Gateway", "text/plain; charset=utf-8",
                    "No se pudo descargar/verificar el contenido .chain (" + e.getMessage() + ")", CSP_PORTAL);
        }
    }

    @SuppressWarnings("unchecked")
    private String buildPortalHtml() {
        Map<String, Object> st = engine.getStatusSnapshot();
        HybridModePolicy.Status mode = engine.getModeStatus();
        String mState = JsonCodec.getString(st, "miningState", "paused_light");
        String countdown = JsonCodec.getString(st, "nextBlockCountdown", "listo ahora");
        String intervalLabel = JsonCodec.getString(st, "blockIntervalLabel", "20 min");
        long nextIdx = JsonCodec.getLong(st, "nextBlockIndex", 1L);
        String miningLabel;
        if ("hashing".equals(mState)) {
            miningLabel = "Minando #" + JsonCodec.getLong(st, "miningTargetIndex", nextIdx)
                    + " (" + JsonCodec.getLong(st, "hashRateHps", 0L) + " H/s)";
        } else if ("waiting_interval".equals(mState)) {
            miningLabel = "En espera (" + countdown + ")";
        } else if ("waiting_sync".equals(mState)) {
            miningLabel = "Sincronizando cadena";
        } else if ("ready".equals(mState)) {
            miningLabel = "Listo para minar #" + nextIdx;
        } else if ("paused_light".equals(mState)) {
            miningLabel = "Pausada (modo ligero)";
        } else {
            miningLabel = "Detenida";
        }

        StringBuilder domainRows = new StringBuilder();
        List<Map<String, Object>> pub = engine.chain.listPublicDomains();
        if (pub.isEmpty()) {
            domainRows.append("<tr><td colspan=\"3\" class=\"muted\">Sin dominios .chain todavia. Conecta un nodo PC con dominios publicados o abre http://web.chain.</td></tr>");
        } else {
            for (Map<String, Object> d : pub) {
                String n = esc(String.valueOf(d.get("name")));
                String blk = esc(String.valueOf(d.get("blockIndex")));
                String rawName = String.valueOf(d.get("name"));
                String baseName = rawName.endsWith(".chain") ? rawName.substring(0, rawName.length() - 6) : rawName;
                String cmd = esc("chain-publica " + rawName + " --file \"$env:USERPROFILE\\Desktop\\" + baseName + ".html\"");
                domainRows.append("<tr><td><strong>").append(n).append("</strong><div class=\"sub\">http://")
                        .append(n).append(" &middot; /ver/").append(n).append("</div>")
                        .append("<div class=\"sub mono\">").append(cmd).append("</div></td><td>#").append(blk)
                        .append("</td><td><a class=\"btn\" href=\"/ver/").append(n).append("\">Abrir</a></td></tr>");
            }
        }

        StringBuilder blkRows = new StringBuilder();
        SimpleDateFormat fmt = new SimpleDateFormat("HH:mm:ss", Locale.US);
        List<Map<String, Object>> recents = engine.chain.getRecentBlocksSummary(10, engine.wallet.address);
        for (Map<String, Object> b : recents) {
            long idx = JsonCodec.getLong(b, "index", 0L);
            String h = JsonCodec.getString(b, "hash", "");
            String hShort = h.length() > 12 ? h.substring(0, 12) + "..." : h;
            long ts = JsonCodec.getLong(b, "timestamp", 0L);
            String timeStr = idx == 0L ? "-" : fmt.format(new Date(ts));
            String minerLbl = JsonCodec.getString(b, "minerLabel", "Otro nodo");
            blkRows.append("<tr><td class=\"mono\">#").append(idx)
                    .append("</td><td>").append(esc(minerLbl))
                    .append("</td><td class=\"mono\">").append(esc(hShort))
                    .append("</td><td class=\"sub\">").append(esc(timeStr)).append("</td></tr>");
        }

        int seedCount = engine.getBootstrapTargets().size();
        List<String> rejected = engine.getRejectedTargets();
        String bootLine = seedCount == 0
                ? "0 semillas cifradas (esperando token chain:// o semilla publica wss://)"
                : seedCount + " semilla(s) cifrada(s) TLS (sin IPs expuestas)";
        String rejHtml = rejected.isEmpty() ? "" : "<div class=\"warn\">Enlace sin cifrar bloqueado: esta app solo acepta conexiones cifradas wss:// / chain://.</div>";

        String modeText = "full".equals(mode.effectiveMode) ? "COMPLETO" : "LIGERO";
        return "<!DOCTYPE html><html lang=\"es\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<meta http-equiv=\"refresh\" content=\"5\"><title>Mi-Chain Android v1.0.11</title>"
                + "<style>:root{color-scheme:dark}*{box-sizing:border-box}"
                + "body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;font-size:15px;line-height:1.4}"
                + ".w{max-width:680px;margin:0 auto;padding:16px 14px 30px}"
                + "h1{margin:0 0 4px;font-size:1.35rem}h2{margin:0 0 8px;font-size:1rem;color:#cbd5e1}"
                + ".lead{margin:0 0 14px;font-size:.86rem;color:#94a3b8}"
                + ".g{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin-bottom:12px}"
                + ".c{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:12px}"
                + ".sec{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:12px;margin-bottom:12px;overflow-x:auto}"
                + ".k{font-size:.72rem;color:#94a3b8;text-transform:uppercase;letter-spacing:.04em}"
                + ".v{font-size:1.05rem;font-weight:700;margin-top:3px;color:#f8fafc}"
                + ".sub{font-size:.78rem;color:#94a3b8;margin-top:2px}"
                + ".mono{font-family:ui-monospace,Consolas,monospace;font-size:.82rem}"
                + ".warn{margin-top:8px;padding:8px;border-radius:6px;background:#451a03;color:#fed7aa;font-size:.82rem}"
                + ".tip{font-size:.8rem;color:#94a3b8;margin-top:8px}"
                + "table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 6px;border-bottom:1px solid #334155}"
                + "th{font-size:.72rem;text-transform:uppercase;color:#94a3b8}tr:last-child td{border-bottom:none}"
                + ".btn{display:inline-block;padding:6px 12px;background:#2563eb;color:#fff;text-decoration:none;border-radius:6px;font-size:.84rem;font-weight:600}"
                + ".muted{color:#64748b;font-size:.86rem}</style></head><body><div class=\"w\">"
                + "<h1>Mi-Chain &middot; Nodo Android</h1>"
                + "<p class=\"lead\">v1.0.11 &middot; Nodo P2P cifrado &middot; <a href=\"/blocks\" style=\"color:#60a5fa\">Explorar bloques</a> &middot; <a href=\"/blocks.json\" style=\"color:#60a5fa\">Descargar JSON</a></p>"
                + "<div class=\"g\">"
                + "<div class=\"c\"><div class=\"k\">Modo</div><div class=\"v\">" + esc(modeText) + "</div><div class=\"sub\">" + esc(mode.reason) + "</div></div>"
                + "<div class=\"c\"><div class=\"k\">Peers</div><div class=\"v\">" + esc(String.valueOf(st.get("peerCount"))) + "</div><div class=\"sub\">Red P2P</div></div>"
                + "<div class=\"c\"><div class=\"k\">Cadena</div><div class=\"v\">Bloque #" + esc(String.valueOf(st.get("chainHeight"))) + "</div><div class=\"sub\">Proximo: #" + nextIdx + "</div></div>"
                + "<div class=\"c\"><div class=\"k\">Saldo</div><div class=\"v\">" + esc(String.valueOf(st.get("balance"))) + " tokens</div><div class=\"sub\">2 tokens/bloque</div></div>"
                + "<div class=\"c\"><div class=\"k\">Cadencia</div><div class=\"v\">" + esc(intervalLabel) + "</div><div class=\"sub\">Proximo bloque: " + esc(countdown) + "</div></div>"
                + "<div class=\"c\"><div class=\"k\">Mineria</div><div class=\"v\">" + esc(miningLabel) + "</div><div class=\"sub\">Nonce: " + JsonCodec.getLong(st, "miningNonce", 0L) + "</div></div>"
                + "</div>"
                + "<div class=\"sec\"><h2>Red P2P cifrada (rotacion VPS)</h2>"
                + "<div class=\"sub\">Semillas: <span class=\"mono\">" + bootLine + "</span></div>"
                + "<div class=\"sub\">Rol VPS: <span class=\"mono\">" + esc(formatVpsRole(JsonCodec.getMap(st, "vps"))) + "</span></div>"
                + "<div class=\"sub\">Estado: <span class=\"mono\">" + esc(String.valueOf(st.get("lastEvent"))) + "</span></div>"
                + rejHtml
                + "<div class=\"tip\">Nota: si el navegador no abre http://web.chain, desactiva <strong>DNS privado</strong> en Ajustes &rarr; Red de Android.</div>"
                + "</div>"
                + "<div class=\"sec\"><h2>Enlaces .chain verificados (" + pub.size() + ")</h2>"
                + "<table><thead><tr><th>Dominio</th><th>Bloque</th><th>Visor</th></tr></thead><tbody>"
                + domainRows + "</tbody></table></div>"
                + "<div class=\"sec\"><h2>Secuencia de bloques (quien mino cada uno)</h2>"
                + "<table><thead><tr><th>#</th><th>Minador</th><th>Hash</th><th>Hora</th></tr></thead><tbody>"
                + blkRows + "</tbody></table>"
                + "<div class=\"tip\"><a class=\"btn\" href=\"/blocks\">Ver todos y hashes</a> &nbsp; <a class=\"btn\" style=\"background:#334155\" href=\"/blocks.json\">Descargar JSON</a></div></div>"
                + "<p class=\"muted\">Node ID: <span class=\"mono\">" + esc(engine.wallet.nodeId) + "</span> &middot; Solo lectura, CSP estricta sin JS.</p>"
                + "</div></body></html>";
    }

    private String buildBlocksExplorerHtml(int page) {
        final int perPage = 15;
        int totalBlocks = engine.chain.getHeaderHeight() + 1;
        int totalPages = Math.max(1, (totalBlocks + perPage - 1) / perPage);
        int safePage = Math.min(Math.max(0, page), totalPages - 1);
        int offset = safePage * perPage;

        List<Map<String, Object>> pending = engine.getPendingTransactions();
        StringBuilder pendHtml = new StringBuilder();
        if (pending.isEmpty()) {
            pendHtml.append("<div class=\"muted\">Sin transacciones pendientes en cola.</div>");
        } else {
            pendHtml.append("<table><thead><tr><th>Tipo</th><th>Detalle</th><th>Gas</th></tr></thead><tbody>");
            for (Map<String, Object> tx : pending) {
                String t = JsonCodec.getString(tx, "type", "");
                String n = JsonCodec.getString(tx, "name", "");
                String det = n.isEmpty() ? (JsonCodec.getDouble(tx, "amount", 0.0) + " tokens") : n;
                pendHtml.append("<tr><td class=\"mono\">").append(esc(t))
                        .append("</td><td>").append(esc(det))
                        .append("</td><td class=\"mono\">").append(JsonCodec.getDouble(tx, "fee", 0.0))
                        .append("</td></tr>");
            }
            pendHtml.append("</tbody></table>");
        }

        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US);
        List<Map<String, Object>> rows = engine.getBlocksPage(offset, perPage);
        StringBuilder cards = new StringBuilder();
        for (Map<String, Object> r : rows) {
            int idx = (int) JsonCodec.getLong(r, "index", 0L);
            long ts = JsonCodec.getLong(r, "timestamp", 0L);
            String who = JsonCodec.getString(r, "minerLabel", "Otro nodo");
            String hash = JsonCodec.getString(r, "hash", "");
            String prev = JsonCodec.getString(r, "previousHash", "");
            String mrk = JsonCodec.getString(r, "merkleRoot", "");
            long nonce = JsonCodec.getLong(r, "nonce", 0L);
            long diff = JsonCodec.getLong(r, "difficulty", 0L);
            cards.append("<div class=\"sec\">")
                    .append("<h2>Bloque #").append(idx).append(" &middot; ").append(esc(who))
                    .append(" <span class=\"sub\" style=\"font-weight:400\">").append(idx == 0 ? "Genesis" : fmt.format(new Date(ts)))
                    .append("</span></h2>")
                    .append("<div class=\"sub mono\"><strong>hash:</strong> ").append(esc(hash)).append("</div>")
                    .append("<div class=\"sub mono\"><strong>prev:</strong> ").append(esc(prev)).append("</div>")
                    .append("<div class=\"sub mono\"><strong>merkle:</strong> ").append(esc(mrk)).append("</div>")
                    .append("<div class=\"sub mono\">nonce=").append(nonce).append(" &middot; dif=").append(diff)
                    .append(" &middot; <a style=\"color:#60a5fa\" href=\"/api/block/").append(idx).append("\">JSON</a></div>");

            Map<String, Object> full = engine.chain.getFullBlock(idx);
            List<Object> txs = full != null ? JsonCodec.getList(full, "transactions") : null;
            if (txs != null && !txs.isEmpty()) {
                cards.append("<table style=\"margin-top:8px\"><thead><tr><th>Tx</th><th>Detalle</th><th>Valor/Gas</th></tr></thead><tbody>");
                for (Object o : txs) {
                    if (!(o instanceof Map)) continue;
                    @SuppressWarnings("unchecked")
                    Map<String, Object> tx = (Map<String, Object>) o;
                    String type = JsonCodec.getString(tx, "type", "");
                    String name = JsonCodec.getString(tx, "name", "");
                    double amt = JsonCodec.getDouble(tx, "amount", 0.0);
                    double fee = JsonCodec.getDouble(tx, "fee", 0.0);
                    Map<String, Object> data = JsonCodec.getMap(tx, "data");
                    boolean isPub = data != null && JsonCodec.getBoolean(data, "isPublic", false);
                    String detHtml;
                    if (!name.isEmpty()) {
                        detHtml = isPub
                                ? "<a style=\"color:#60a5fa\" href=\"/ver/" + esc(name) + "\">" + esc(name) + " (abrir)</a>"
                                : esc(name) + " (privado)";
                    } else if ("REWARD".equals(type)) {
                        String to = JsonCodec.getString(tx, "to", "");
                        detHtml = "Recompensa a " + esc(to.length() > 10 ? to.substring(0, 8) + "..." : to);
                    } else {
                        String to = JsonCodec.getString(tx, "to", "");
                        detHtml = "Transfer a " + esc(to.length() > 10 ? to.substring(0, 8) + "..." : to);
                    }
                    String valStr = "REWARD".equals(type)
                            ? ("+" + amt)
                            : ("TRANSFER".equals(type) ? ("-" + amt + " (gas " + fee + ")") : ("gas " + fee));
                    cards.append("<tr><td class=\"mono\">").append(esc(type))
                            .append("</td><td>").append(detHtml)
                            .append("</td><td class=\"mono\">").append(esc(valStr))
                            .append("</td></tr>");
                }
                cards.append("</tbody></table>");
            } else if (idx > 0) {
                cards.append("<div class=\"sub\" style=\"margin-top:6px\">Cabecera ligera sincronizada (tx completas en nodos completos).</div>");
            }
            cards.append("</div>");
        }

        String prevLink = safePage > 0 ? "<a class=\"btn\" href=\"/blocks?page=" + (safePage - 1) + "\">&larr; Recientes</a>" : "<span class=\"muted\">&larr; Recientes</span>";
        String nextLink = safePage + 1 < totalPages ? "<a class=\"btn\" href=\"/blocks?page=" + (safePage + 1) + "\">Anteriores &rarr;</a>" : "<span class=\"muted\">Anteriores &rarr;</span>";

        return "<!DOCTYPE html><html lang=\"es\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>Explorador de bloques &middot; Mi-Chain</title>"
                + "<style>:root{color-scheme:dark}*{box-sizing:border-box}"
                + "body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#090c10;color:#e2e8f0;font-size:14px;line-height:1.4}"
                + ".w{max-width:760px;margin:0 auto;padding:16px 14px 32px}"
                + "h1{margin:0 0 6px;font-size:1.3rem}h2{margin:0 0 6px;font-size:.98rem;color:#f8fafc}"
                + ".sec{background:#121720;border:1px solid #222b3a;border-radius:10px;padding:12px;margin-bottom:10px;overflow-x:auto}"
                + ".bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:10px 0 14px}"
                + ".sub{font-size:.78rem;color:#94a3b8;word-break:break-all}.mono{font-family:ui-monospace,Consolas,monospace}"
                + ".btn{display:inline-block;padding:7px 12px;background:#2563eb;color:#fff;text-decoration:none;border-radius:7px;font-size:.82rem;font-weight:600}"
                + ".btn2{background:#1f2937;border:1px solid #334155}"
                + ".muted{color:#64748b;font-size:.82rem}"
                + "table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:6px;border-bottom:1px solid #222b3a;font-size:.8rem}"
                + "th{color:#94a3b8;text-transform:uppercase;font-size:.7rem}tr:last-child td{border-bottom:none}"
                + "</style></head><body><div class=\"w\">"
                + "<h1>Explorador de bloques &middot; Mi-Chain</h1>"
                + "<div class=\"sub\">Altura #" + (totalBlocks - 1) + " &middot; Pagina " + (safePage + 1) + " / " + totalPages
                + " &middot; Solo lectura, sin JavaScript (las paginas publicas .chain se abren directo y las privadas requieren ?key=).</div>"
                + "<div class=\"bar\"><a class=\"btn btn2\" href=\"/\">&larr; Portal</a>"
                + "<a class=\"btn\" href=\"/blocks.json\">Descargar bloques (JSON)</a></div>"
                + "<div class=\"sec\"><h2>En cola para el siguiente bloque (" + pending.size() + ")</h2>" + pendHtml + "</div>"
                + cards
                + "<div class=\"bar\" style=\"justify-content:space-between\">" + prevLink + "<span class=\"muted\">Pagina " + (safePage + 1) + " / " + totalPages + "</span>" + nextLink + "</div>"
                + "</div></body></html>";
    }

    private static void sendDownload(OutputStream out, String ct, String fileName, byte[] body, boolean headOnly) throws IOException {
        String hdr = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: " + ct + "\r\n"
                + "Content-Disposition: attachment; filename=\"" + fileName + "\"\r\n"
                + "Content-Length: " + body.length + "\r\n"
                + "Content-Security-Policy: " + CSP_PORTAL + "\r\n"
                + "X-Content-Type-Options: nosniff\r\n"
                + "Cache-Control: no-store\r\n"
                + "Connection: close\r\n\r\n";
        out.write(hdr.getBytes(StandardCharsets.US_ASCII));
        if (!headOnly && body.length > 0) {
            out.write(body);
        }
        out.flush();
    }

    private static void sendJson(OutputStream out, int code, String msg, Map<String, Object> obj) throws IOException {
        sendBytes(out, code, msg, "application/json; charset=utf-8",
                JsonCodec.stringify(obj).getBytes(StandardCharsets.UTF_8), CSP_PORTAL, false);
    }

    private static void sendText(OutputStream out, int code, String msg, String ct, String text, String csp) throws IOException {
        sendBytes(out, code, msg, ct, text.getBytes(StandardCharsets.UTF_8), csp, false);
    }

    private static void sendBytes(OutputStream out, int code, String msg, String ct, byte[] body, String csp, boolean headOnly) throws IOException {
        sendBytes(out, code, msg, ct, body, csp, headOnly, false);
    }

    private static void sendBytes(OutputStream out, int code, String msg, String ct, byte[] body, String csp, boolean headOnly, boolean fallbackPrevious) throws IOException {
        String hdr = "HTTP/1.1 " + code + " " + msg + "\r\n"
                + "Content-Type: " + ct + "\r\n"
                + "Content-Length: " + body.length + "\r\n"
                + "Content-Security-Policy: " + csp + "\r\n"
                + "X-Content-Type-Options: nosniff\r\n"
                + "X-Frame-Options: DENY\r\n"
                + "Referrer-Policy: no-referrer\r\n"
                + "Cache-Control: no-store\r\n"
                + (fallbackPrevious ? "X-Mi-Chain-Version: previous-verified\r\n" : "")
                + "Connection: close\r\n\r\n";
        out.write(hdr.getBytes(StandardCharsets.US_ASCII));
        if (!headOnly && body.length > 0) {
            out.write(body);
        }
        out.flush();
    }

    private static String readHeaders(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int state = 0;
        while (out.size() < 16384) {
            int b = in.read();
            if (b < 0) return null;
            out.write(b);
            if ((state == 0 || state == 2) && b == '\r') state++;
            else if ((state == 1 || state == 3) && b == '\n') state++;
            else state = (b == '\r') ? 1 : 0;
            if (state == 4) return new String(out.toByteArray(), StandardCharsets.US_ASCII);
        }
        return null;
    }

    private static byte[] readExact(InputStream in, int len) throws IOException {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) break;
            off += n;
        }
        return buf;
    }

    private static String stripPort(String host) {
        if (host.startsWith("[")) {
            int end = host.indexOf(']');
            return end > 0 ? host.substring(0, end + 1) : host;
        }
        int col = host.indexOf(':');
        return col > 0 ? host.substring(0, col) : host;
    }

    private static String parseQueryParam(String query, String key) {
        if (query == null || query.isEmpty()) return null;
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && pair.substring(0, eq).equalsIgnoreCase(key)) {
                return pair.substring(eq + 1);
            }
        }
        return null;
    }

    private static String formatVpsRole(Map<String, Object> vps) {
        if (vps == null) return "CLIENT_LIGHT";
        String role = JsonCodec.getString(vps, "selfRole", "CLIENT_LIGHT");
        long pool = JsonCodec.getLong(vps, "poolSize", 0L);
        long rank = JsonCodec.getLong(vps, "selfRank", -1L);
        if ("PRIMARY_VPS".equals(role)) return "PRIMARY_VPS (turno #1/" + pool + ")";
        if ("ROTATING_VPS".equals(role)) return "ROTATING_VPS (turno #" + rank + "/" + pool + ")";
        return "En espera (al cargar + Wi-Fi te unes como VPS)";
    }

    private static String esc(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }
}
