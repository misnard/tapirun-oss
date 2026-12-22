package fr.sentiers.carnet

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Fill
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

val Paper = Color(0xfff9f8f1)
private val Pine = Color(0xff153d32)
private val Clay = Color(0xffb74422)
private val Muted = Color(0xff50665e)
private data class Trail(val name: String, val region: String, val distance: String,
                         val duration: String, val ascent: String)
private val trails = listOf(
    Trail("Lac d’Anterne", "Haute-Savoie", "14 km", "5 h 30", "860 m"),
    Trail("Les Ocres de Rustrel", "Vaucluse", "4,2 km", "1 h 45", "110 m"),
    Trail("Le pic du Midi", "Hautes-Pyrénées", "12 km", "4 h 50", "780 m"),
    Trail("Les lacs des Millefonts", "Alpes-Maritimes", "8 km", "3 h 20", "480 m"),
    Trail("La crête des Gittes", "Savoie", "9 km", "3 h 45", "530 m")
)
private val items = listOf("Gourde", "Carte du massif", "Veste imperméable", "Lunettes de soleil",
    "Casquette", "Pique-nique", "Crème solaire", "Lampe frontale", "Trousse de secours",
    "Batterie de secours", "Polaire", "Bâtons")
private enum class Page { Explore, Detail, Plan, Checklist, Saved }

class MainActivity : ComponentActivity() {
    @OptIn(ExperimentalComposeUiApi::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val prefs = getSharedPreferences("trails", MODE_PRIVATE)
        setContent {
            var saved by remember { mutableIntStateOf(prefs.getInt("saved", 0)) }
            var page by rememberSaveable { mutableStateOf(Page.Explore) }
            var index by rememberSaveable { mutableIntStateOf(0) }
            var name by rememberSaveable { mutableStateOf("") }
            var count by rememberSaveable { mutableIntStateOf(1) }
            var packed by rememberSaveable { mutableIntStateOf(0) }
            val back = {
                page = when (page) {
                    Page.Plan -> Page.Detail
                    Page.Checklist -> Page.Plan
                    else -> Page.Explore
                }
            }
            BackHandler(page != Page.Explore, back)
            val open: (Int) -> Unit = {
                index = it
                name = ""
                count = 1
                packed = 0
                page = Page.Detail
            }
            val selected = trails[index]
            val favorite = saved and (1 shl index) != 0
            MaterialTheme(colorScheme = lightColorScheme(primary = Pine, background = Paper,
                surface = Paper, onSurface = Pine, secondary = Clay, outline = Muted,
                secondaryContainer = Color(0xffdbe8df), onSecondaryContainer = Pine)) {
                Column(Modifier.fillMaxSize().background(Paper).windowInsetsPadding(WindowInsets.safeDrawing)
                    .semantics { testTagsAsResourceId = true }, horizontalAlignment = Alignment.CenterHorizontally) {
                    Column(Modifier.widthIn(max = 610.dp).fillMaxSize().padding(horizontal = 20.dp)) {
                        Header(page, saved, back) { page = Page.Saved }
                        Crossfade(page, animationSpec = tween(180), label = "Itinéraire") { screen ->
                            Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(vertical = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(17.dp)) {
                                when (screen) {
                                    Page.Explore -> {
                                        Title("Où partir ?", 43)
                                        Hero { open(0) }
                                        Title("À découvrir", 26)
                                        Rows(trails.indices.drop(1), saved, open)
                                    }
                                    Page.Detail -> {
                                        Landscape(index, Modifier.fillMaxWidth().height(238.dp).clip(RoundedCornerShape(22.dp)))
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Column(Modifier.weight(1f)) {
                                                Kicker(selected.region)
                                                Title(selected.name)
                                            }
                                            IconButton(onClick = {
                                                saved = saved xor (1 shl index)
                                                prefs.edit().putInt("saved", saved).apply()
                                            }, modifier = Modifier.size(54.dp).background(Clay.copy(.09f), CircleShape)
                                                .semantics { contentDescription = if (favorite) "Retirer des favoris" else "Ajouter aux favoris" }) {
                                                Heart(favorite)
                                            }
                                        }
                                        HorizontalDivider()
                                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                            Stat("Distance", selected.distance)
                                            Stat("Durée", selected.duration)
                                            Stat("Dénivelé", selected.ascent)
                                        }
                                        HorizontalDivider()
                                        Text(if (index == 0) "Au-dessus de la forêt, la pente s’adoucit. Le lac apparaît au pied des falaises des Fiz. Levez les yeux, les gypaètes planent souvent ici."
                                             else "Prenez le temps de faire une pause au sommet avant de retrouver le chemin du retour.",
                                             color = Pine, lineHeight = 24.sp)
                                        Primary("Préparer ma sortie") { page = Page.Plan }
                                    }
                                    Page.Plan -> {
                                        Kicker(selected.name)
                                        Title("Préparer ma sortie")
                                        Text("Qui organise la sortie ?", fontWeight = FontWeight.Bold, color = Pine)
                                        val focus = LocalFocusManager.current
                                        OutlinedTextField(value = name, onValueChange = { name = it }, singleLine = true,
                                            modifier = Modifier.fillMaxWidth().semantics { contentDescription = "Prénom" },
                                            label = { Text("Prénom") }, shape = RoundedCornerShape(14.dp),
                                            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                                            keyboardActions = KeyboardActions(onDone = { focus.clearFocus() }))
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                            Text(if (count == 1) "1 marcheur" else "$count marcheurs",
                                                modifier = Modifier.weight(1f), color = Pine, fontWeight = FontWeight.Bold)
                                            Stepper("−", "Retirer un marcheur", "Decrement", count > 1) { count-- }
                                            Stepper("+", "Ajouter un marcheur", "Increment", count < 12) { count++ }
                                        }
                                        Primary("Créer ma liste", name.isNotBlank()) { page = Page.Checklist }
                                        Text("Prévoir ${count * 2} litres d’eau pour le groupe.", color = Muted)
                                    }
                                    Page.Checklist -> {
                                        Landscape(index, Modifier.fillMaxWidth().height(155.dp).clip(RoundedCornerShape(18.dp)))
                                        Kicker(selected.name)
                                        Title("Sortie de ${name.trim()}", 30)
                                        Text("Sac à dos  ·  ${packed.countOneBits()} / ${items.size}",
                                             fontWeight = FontWeight.Bold, color = Pine)
                                        LinearProgressIndicator(progress = { packed.countOneBits().toFloat() / items.size },
                                            color = Clay, modifier = Modifier.fillMaxWidth())
                                        Column {
                                            items.forEachIndexed { i, item ->
                                                val checked = packed and (1 shl i) != 0
                                                Row(Modifier.fillMaxWidth().heightIn(min = 60.dp)
                                                    .clickable(role = Role.Checkbox) { packed = packed xor (1 shl i) }
                                                    .semantics { stateDescription = if (checked) "Dans le sac" else "À prendre" },
                                                    verticalAlignment = Alignment.CenterVertically) {
                                                    Checkbox(checked, onCheckedChange = null)
                                                    Text(item, modifier = Modifier.padding(start = 16.dp), color = Pine, fontSize = 17.sp,
                                                        textDecoration = if (checked) TextDecoration.LineThrough else null)
                                                }
                                                HorizontalDivider(color = Pine.copy(.12f))
                                            }
                                        }
                                        Primary("Voir mes favoris") { page = Page.Saved }
                                    }
                                    Page.Saved -> {
                                        Title("Mes favoris")
                                        if (saved == 0) Text("Touchez le cœur d’un itinéraire pour le garder ici.", color = Muted)
                                        Rows(trails.indices.filter { saved and (1 shl it) != 0 }, saved, open)
                                        TextButton(onClick = { page = Page.Explore }) { Text("Explorer les sentiers") }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun Header(page: Page, saved: Int, back: () -> Unit, favorites: () -> Unit) {
    Row(Modifier.fillMaxWidth().heightIn(min = 60.dp), verticalAlignment = Alignment.CenterVertically) {
        if (page != Page.Explore) {
            TextButton(onClick = back) { Text("‹  Retour", fontSize = 17.sp) }
        } else {
            Canvas(Modifier.size(32.dp)) {
                val p = Path()
                p.moveTo(0f, size.height * .8f)
                p.lineTo(size.width * .31f, size.height * .22f)
                p.lineTo(size.width * .46f, size.height * .49f)
                p.lineTo(size.width * .65f, size.height * .12f)
                p.lineTo(size.width, size.height * .8f)
                p.close()
                drawPath(p, Pine)
            }
            Text(" Sentiers", color = Pine, fontSize = 21.sp, fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.weight(1f))
        if (page != Page.Saved) {
            FilledTonalButton(onClick = favorites, modifier = Modifier.heightIn(min = 48.dp),
                colors = ButtonDefaults.filledTonalButtonColors(containerColor = Pine.copy(.07f))) {
                Heart(saved != 0)
                Text("  Favoris", color = Pine)
            }
        }
    }
}

@Composable
private fun Heart(filled: Boolean) {
    Canvas(Modifier.size(22.dp)) {
        val w = size.width
        val h = size.height
        val path = Path().apply {
            moveTo(.5f*w, .90f*h)
            cubicTo(-.45f*w, .22f*h, .30f*w, -.16f*h, .5f*w, .28f*h)
            cubicTo(.70f*w, -.16f*h, 1.45f*w, .22f*h, .5f*w, .90f*h)
            close()
        }
        drawPath(path, Clay, style = if (filled) Fill else Stroke(2.dp.toPx()))
    }
}

@Composable
private fun Title(label: String, size: Int = 33) {
    Text(label, fontFamily = FontFamily.Serif, fontWeight = FontWeight.Bold, fontSize = size.sp,
        lineHeight = (size + 6).sp, letterSpacing = (-.7).sp, color = Pine)
}

@Composable
private fun Kicker(label: String) {
    Text(label.uppercase(), fontWeight = FontWeight.Bold, color = Clay, fontSize = 12.sp, letterSpacing = 1.5.sp)
}

@Composable
private fun Primary(label: String, enabled: Boolean = true, onClick: () -> Unit) {
    Button(onClick = onClick, enabled = enabled, modifier = Modifier.fillMaxWidth().heightIn(min = 58.dp)) {
        Text(label, fontSize = 17.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun Stat(label: String, value: String) {
    Column {
        Text(label, color = Muted, fontSize = 14.sp)
        Text(value, color = Pine, fontSize = 20.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun Stepper(symbol: String, description: String, id: String, enabled: Boolean, onClick: () -> Unit) {
    FilledTonalIconButton(onClick = onClick, enabled = enabled, modifier = Modifier.size(48.dp)
        .testTag(id).semantics { contentDescription = description }) {
        Text(symbol, fontSize = 23.sp)
    }
}

@Composable
private fun Hero(open: () -> Unit) {
    val trail = trails[0]
    Box(Modifier.fillMaxWidth().height(282.dp).clip(RoundedCornerShape(24.dp))
        .clickable(role = Role.Button, onClick = open)
        .clearAndSetSemantics { contentDescription = trail.name; role = Role.Button },
        contentAlignment = Alignment.BottomStart) {
        Landscape(0, Modifier.matchParentSize())
        Column(Modifier.fillMaxWidth().background(Brush.verticalGradient(listOf(Color.Transparent, Pine.copy(.96f))))
            .padding(start = 19.dp, top = 45.dp, end = 16.dp, bottom = 22.dp)) {
            Text(trail.region.uppercase(), color = Color.White, fontWeight = FontWeight.Bold,
                fontSize = 12.sp, letterSpacing = 2.sp)
            Text(trail.name, color = Color.White, fontFamily = FontFamily.Serif,
                fontWeight = FontWeight.Bold, fontSize = 30.sp)
            Text("${trail.distance}    ·    ${trail.duration}", color = Color.White, fontWeight = FontWeight.Medium)
        }
    }
}

@Composable
private fun Rows(indices: List<Int>, saved: Int, open: (Int) -> Unit) {
    for (i in indices) {
        val trail = trails[i]
        Row(Modifier.fillMaxWidth().clickable(role = Role.Button) { open(i) }
            .clearAndSetSemantics { contentDescription = trail.name; role = Role.Button },
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            Landscape(i, Modifier.size(84.dp, 72.dp).clip(RoundedCornerShape(14.dp)))
            Column(Modifier.weight(1f)) {
                Text(trail.name, color = Pine, fontWeight = FontWeight.Bold, fontSize = 17.sp)
                Text("${trail.region}  ·  ${trail.duration}", color = Muted, fontSize = 14.sp)
            }
            if (saved and (1 shl i) != 0) Heart(true) else Text("›", fontSize = 26.sp, color = Clay)
        }
        HorizontalDivider(color = Pine.copy(.12f))
    }
}
