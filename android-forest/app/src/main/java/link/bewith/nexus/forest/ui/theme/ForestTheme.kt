package link.bewith.nexus.forest.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

@Immutable
data class ForestColors(
    val isDark: Boolean,
    val canvas: Color,
    val card: Color,
    val heroTintStart: Color,
    val heroTintEnd: Color,
    val subtle: Color,
    val primary: Color,
    val primarySoft: Color,
    val primaryBorder: Color,
    val onPrimary: Color,
    val success: Color,
    val warn: Color,
    val warnSoft: Color,
    val danger: Color,
    val dangerSoft: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val border: Color,
    val terminalBg: Color,
)

val ForestLightColors = ForestColors(
    isDark = false,
    canvas = Color(0xFFF7F6F1),
    card = Color(0xFFFFFFFF),
    heroTintStart = Color(0xFFEFF6F1),
    heroTintEnd = Color(0xFFFFFFFF),
    subtle = Color(0xFFEFEEE8),
    primary = Color(0xFF5B9A76),
    primarySoft = Color(0xFFE8F2EC),
    primaryBorder = Color(0x575B9A76),
    onPrimary = Color(0xFFFFFFFF),
    success = Color(0xFF3E7B5A),
    warn = Color(0xFFC68A36),
    warnSoft = Color(0xFFFDF6E8),
    danger = Color(0xFFB94A48),
    dangerSoft = Color(0xFFFCECEC),
    textPrimary = Color(0xFF26302B),
    textSecondary = Color(0xFF6D7872),
    border = Color(0x1426302B),
    terminalBg = Color(0xFF1B241F),
)

val ForestDarkColors = ForestColors(
    isDark = true,
    canvas = Color(0xFF141916),
    card = Color(0xFF1D2420),
    heroTintStart = Color(0xFF1E2A23),
    heroTintEnd = Color(0xFF1D2420),
    subtle = Color(0xFF242E28),
    primary = Color(0xFF7AB893),
    primarySoft = Color(0xFF24352B),
    primaryBorder = Color(0x617AB893),
    onPrimary = Color(0xFF141916),
    success = Color(0xFF7AB893),
    warn = Color(0xFFD9A05B),
    warnSoft = Color(0xFF2E261A),
    danger = Color(0xFFE07A78),
    dangerSoft = Color(0xFF332020),
    textPrimary = Color(0xFFE6EDE8),
    textSecondary = Color(0xFF9EB0A6),
    border = Color(0xFF2B352F),
    terminalBg = Color(0xFF101613),
)

val LocalForestColors = staticCompositionLocalOf { ForestLightColors }

object ForestTheme {
    val colors: ForestColors
        @Composable
        get() = LocalForestColors.current
}

@Composable
fun NexusForestTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val forest = if (darkTheme) ForestDarkColors else ForestLightColors
    val m3Scheme = if (darkTheme) {
        darkColorScheme(
            primary = forest.primary,
            onPrimary = forest.onPrimary,
            background = forest.canvas,
            onBackground = forest.textPrimary,
            surface = forest.card,
            onSurface = forest.textPrimary,
            surfaceVariant = forest.subtle,
            onSurfaceVariant = forest.textSecondary,
            outline = forest.border,
            error = forest.danger,
        )
    } else {
        lightColorScheme(
            primary = forest.primary,
            onPrimary = forest.onPrimary,
            background = forest.canvas,
            onBackground = forest.textPrimary,
            surface = forest.card,
            onSurface = forest.textPrimary,
            surfaceVariant = forest.subtle,
            onSurfaceVariant = forest.textSecondary,
            outline = forest.border,
            error = forest.danger,
        )
    }

    CompositionLocalProvider(LocalForestColors provides forest) {
        MaterialTheme(
            colorScheme = m3Scheme,
            content = content,
        )
    }
}
