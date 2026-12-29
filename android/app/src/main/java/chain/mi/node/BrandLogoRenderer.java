package chain.mi.node;

import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;

import chain.mi.node.core.QrCodeEncoder;

/**
 * Renders the Mi-Chain custom emblem (browser globe + miner pickaxe + distinct
 * secure upload green arrow & download cyan arrow) and high-EC Wallet QR bitmaps
 * with the logo centered safely inside the Level-H 30% error-correction budget.
 */
public final class BrandLogoRenderer {
    private BrandLogoRenderer() {}

    public static Bitmap renderLogoBitmap(int sizePx) {
        Bitmap bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(bmp);
        drawBrandEmblem(canvas, 0f, 0f, sizePx);
        return bmp;
    }

    public static void drawBrandEmblem(Canvas canvas, float left, float top, float size) {
        canvas.save();
        canvas.translate(left, top);
        float s = size / 108f;

        Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);

        // Obsidian circular badge
        p.setStyle(Paint.Style.FILL);
        p.setColor(Color.parseColor("#0B1220"));
        canvas.drawCircle(54f * s, 54f * s, 52f * s, p);

        p.setStyle(Paint.Style.STROKE);
        p.setStrokeWidth(2.6f * s);
        p.setColor(Color.parseColor("#2563EB"));
        canvas.drawCircle(54f * s, 54f * s, 50f * s, p);

        // Browser Globe / Planet
        p.setStyle(Paint.Style.FILL);
        p.setColor(Color.parseColor("#13294B"));
        canvas.drawCircle(54f * s, 54f * s, 26f * s, p);

        p.setStyle(Paint.Style.STROKE);
        p.setColor(Color.parseColor("#3B82F6"));
        p.setStrokeWidth(3.2f * s);
        canvas.drawCircle(54f * s, 54f * s, 26f * s, p);

        // Meridians & parallels
        p.setColor(Color.parseColor("#60A5FA"));
        p.setStrokeWidth(1.9f * s);
        canvas.drawLine(29f * s, 54f * s, 79f * s, 54f * s, p);
        RectF ovalMer = new RectF(42f * s, 28f * s, 66f * s, 80f * s);
        canvas.drawOval(ovalMer, p);
        RectF ovalLatTop = new RectF(32f * s, 38f * s, 76f * s, 49f * s);
        canvas.drawArc(ovalLatTop, 0f, 180f, false, p);
        RectF ovalLatBot = new RectF(32f * s, 59f * s, 76f * s, 70f * s);
        canvas.drawArc(ovalLatBot, 180f, 180f, false, p);

        // Miner Pickaxe handle
        p.setColor(Color.parseColor("#E2E8F0"));
        p.setStrokeWidth(4.4f * s);
        p.setStrokeCap(Paint.Cap.ROUND);
        canvas.drawLine(39f * s, 69f * s, 64f * s, 44f * s, p);

        // Miner Pickaxe gold blade
        Path blade = new Path();
        blade.moveTo(47f * s, 35f * s);
        blade.cubicTo(56f * s, 34f * s, 66f * s, 39f * s, 73f * s, 52f * s);
        blade.lineTo(66f * s, 56f * s);
        blade.cubicTo(61f * s, 47f * s, 54f * s, 43f * s, 46f * s, 42f * s);
        blade.close();
        p.setStyle(Paint.Style.FILL);
        p.setColor(Color.parseColor("#F59E0B"));
        canvas.drawPath(blade, p);

        // Secure UPLOAD arrow (top-right, emerald green)
        p.setStyle(Paint.Style.STROKE);
        p.setColor(Color.parseColor("#22C55E"));
        p.setStrokeWidth(4.0f * s);
        p.setStrokeCap(Paint.Cap.ROUND);
        p.setStrokeJoin(Paint.Join.ROUND);
        canvas.drawLine(84f * s, 44f * s, 84f * s, 21f * s, p);
        Path upHead = new Path();
        upHead.moveTo(76f * s, 29f * s);
        upHead.lineTo(84f * s, 21f * s);
        upHead.lineTo(92f * s, 29f * s);
        canvas.drawPath(upHead, p);

        // Secure DOWNLOAD arrow (bottom-left, sky cyan)
        p.setColor(Color.parseColor("#38BDF8"));
        canvas.drawLine(24f * s, 64f * s, 24f * s, 87f * s, p);
        Path dnHead = new Path();
        dnHead.moveTo(16f * s, 79f * s);
        dnHead.lineTo(24f * s, 87f * s);
        dnHead.lineTo(32f * s, 79f * s);
        canvas.drawPath(dnHead, p);

        // Mini padlock shield accent (top-left)
        p.setStyle(Paint.Style.FILL);
        p.setColor(Color.parseColor("#22C55E"));
        RectF lockBody = new RectF(22f * s, 24f * s, 34f * s, 34f * s);
        canvas.drawRoundRect(lockBody, 2.2f * s, 2.2f * s, p);
        p.setStyle(Paint.Style.STROKE);
        p.setStrokeWidth(2.2f * s);
        RectF shackle = new RectF(24.5f * s, 18.5f * s, 31.5f * s, 27.5f * s);
        canvas.drawArc(shackle, 180f, 180f, false, p);

        canvas.restore();
    }

    /**
     * Generates a high-contrast Wallet QR bitmap (Level H = 30% error correction)
     * with the Mi-Chain planet+pickaxe+bandwidth logo centered cleanly inside ~20% area.
     */
    public static Bitmap renderWalletQrBitmap(String walletAddress, int targetPx) {
        QrCodeEncoder qr = QrCodeEncoder.encodeHighEc(walletAddress);
        int quiet = 4;
        int totalMods = qr.size + quiet * 2;
        int modPx = Math.max(4, targetPx / totalMods);
        int imgPx = totalMods * modPx;

        Bitmap bmp = Bitmap.createBitmap(imgPx, imgPx, Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(bmp);
        canvas.drawColor(Color.WHITE);

        Paint darkPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        darkPaint.setColor(Color.parseColor("#0B1120"));
        darkPaint.setStyle(Paint.Style.FILL);

        // Reserve centered square ~21% of QR width (<= 5% of total area, well under Level H 30% budget!)
        float centerX = imgPx / 2f;
        float centerY = imgPx / 2f;
        float logoSize = (qr.size * modPx) * 0.24f;
        float padRadius = logoSize * 0.59f;

        for (int r = 0; r < qr.size; r++) {
            for (int c = 0; c < qr.size; c++) {
                if (!qr.modules[r][c]) continue;
                float x = (c + quiet) * modPx;
                float y = (r + quiet) * modPx;
                float cx = x + modPx * 0.5f;
                float cy = y + modPx * 0.5f;
                float dx = cx - centerX;
                float dy = cy - centerY;
                if (dx * dx + dy * dy < padRadius * padRadius) continue;
                canvas.drawRect(x, y, x + modPx, y + modPx, darkPaint);
            }
        }

        // Crisp white halo behind centered brand emblem
        Paint halo = new Paint(Paint.ANTI_ALIAS_FLAG);
        halo.setColor(Color.WHITE);
        halo.setStyle(Paint.Style.FILL);
        canvas.drawCircle(centerX, centerY, padRadius, halo);

        drawBrandEmblem(canvas, centerX - logoSize / 2f, centerY - logoSize / 2f, logoSize);
        return bmp;
    }
}
