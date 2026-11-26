package com.arena.vpn.util

import android.graphics.Bitmap
import android.graphics.Color
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/**
 * P4-02 — Offline QR for `arena://` profile URIs.
 *
 * Uses `zxing-core` (~120KB after R8) — no MLKit, no CameraX dependency here.
 * `AetherCommandBuilder.exportProfileUri()` already GZIP+Base64 (≈ <350 bytes),
 * so a single QR fits comfortably at EC=M.
 */
object QrCodeUtil {
    fun generateBitmap(text: String, sizePx: Int = 512): Bitmap? = runCatching {
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.MARGIN to 1,
            EncodeHintType.CHARACTER_SET to "UTF-8"
        )
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.RGB_565)
        for (y in 0 until sizePx) {
            for (x in 0 until sizePx) {
                bmp.setPixel(x, y, if (matrix.get(x, y)) Color.BLACK else Color.WHITE)
            }
        }
        bmp
    }.getOrNull()

    fun isProbablyArenaUri(text: String): Boolean =
        text.trim().startsWith("arena://")
}
