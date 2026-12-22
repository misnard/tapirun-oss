package fr.sentiers.carnet

import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import kotlin.math.cos
import kotlin.math.pow
import kotlin.math.sin

private val inks = listOf(
    listOf(0x81BFC5, 0xFFE4AB, 0xFA8043, 0x708F92, 0x365F70, 0x1D7D78, 0x7CC6B3, 0x145342, 0x0C352D),
    listOf(0xECAA87, 0xFFE4AF, 0xFFEEB6, 0xC56C4E, 0x883F34, 0xCA7855, 0xECB971, 0x672D29, 0x381F26),
    listOf(0x779CC2, 0xEBDAF0, 0xFFE2A9, 0x8183A3, 0x4F5382, 0x4D82A0, 0x91B9CF, 0x32395D, 0x161E3D)
).map { colors -> colors.map { Color(it or 0xff000000.toInt()) } }

// Original postcard artwork from Sentiers, drawn at the actual size of each card.
@Composable
fun Landscape(edition: Int, modifier: Modifier) {
    Canvas(modifier) {
        val c = inks[edition % inks.size]
        val w = size.width
        val h = size.height
        fun plate(color: Color, vararg points: Float) {
            val p = Path()
            p.moveTo(points[0] * w, points[1] * h)
            for (i in 2 until points.size step 2) p.lineTo(points[i] * w, points[i + 1] * h)
            p.close()
            drawPath(p, color)
        }
        drawRect(Brush.verticalGradient(listOf(c[0], c[1])))
        drawCircle(c[2], size.minDimension * .145f, Offset(w * .72f, h * .29f))
        for ((x, y) in listOf(.51f to .22f, .56f to .18f, .58f to .24f)) {
            for (dir in listOf(-1, 1)) drawLine(c[8], Offset(w * x, h * (y + .012f)),
                Offset(w * (x + .016f * dir), h * y), w * .003f)
        }
        plate(c[3], 0f,.34f, .14f,.21f, .22f,.30f, .33f,.11f, .37f,.19f, .40f,.20f,
            .56f,.47f, .68f,.34f, .75f,.41f, .92f,.20f, 1f,.29f, 1f,.72f, 0f,.72f)
        plate(c[4], .33f,.11f, .37f,.19f, .40f,.20f, .56f,.47f, .70f,.62f, .44f,.63f,
            .35f,.43f, .385f,.45f, .31f,.28f)
        plate(Paper, .21f,.32f, .33f,.11f, .37f,.19f, .40f,.20f, .47f,.32f,
            .39f,.26f, .37f,.28f, .333f,.20f, .28f,.32f, .29f,.25f)
        plate(c[4], .52f,.61f, .73f,.44f, .76f,.46f, .93f,.31f, 1f,.3f, 1f,.7f)
        plate(c[5], 0f,.29f, .18f,.45f, .30f,.47f, .54f,.61f, .75f,.55f,
            .88f,.45f, 1f,.40f, 1f,.68f, 0f,.68f)
        drawRect(Brush.verticalGradient(listOf(c[6], c[5]), startY = h * .62f),
            Offset(0f, h * .62f), Size(w, h * .38f))
        repeat(18) {
            val x = .69f + sin(it * 6.8f) * .051f
            val y = .63f + it * .0135f
            val length = .015f + ((it * 31) % 5) * .012f
            plate(c[1].copy(alpha = .7f), x - length,y, x + length,y, x,y + .005f)
        }
        plate(c[7], 0f,.41f, .13f,.46f, .23f,.58f, .46f,.69f, 0f,.67f)
        plate(c[7], 1f,.53f, .84f,.67f, .66f,.78f, 1f,.84f)
        plate(c[8], 0f,.68f, .37f,.82f, .64f,.96f, .95f,.77f, 1f,.78f, 1f,1f, 0f,1f)
        repeat(62) { i ->
            val x = if (i < 31) i * .014f else 1 - (i - 31) * .013f
            val edge = if (i < 31) x else 1 - x
            val y = .745f + edge * .52f
            val length = (.12f + .35f * cos(i * 3.79f).pow(4)) * (1 - edge * 1.95f)
            repeat(4) { k ->
                val top = y - length * (1 - k * .21f)
                val r = length * h / w * (.085f + k * .037f)
                plate(c[8], x,top, x - r,top + length * .45f, x + r,top + length * .45f)
            }
        }
    }
}
