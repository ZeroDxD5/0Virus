package com.zerovirus.app.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Error
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.zerovirus.app.core.theme.RiskCaution
import com.zerovirus.app.core.theme.RiskCautionContainerDark
import com.zerovirus.app.core.theme.RiskCautionContainerLight
import com.zerovirus.app.core.theme.RiskDanger
import com.zerovirus.app.core.theme.RiskDangerContainerDark
import com.zerovirus.app.core.theme.RiskDangerContainerLight
import com.zerovirus.app.core.theme.ShieldEmerald
import com.zerovirus.app.core.theme.ShieldEmeraldContainerDark
import com.zerovirus.app.core.theme.ShieldEmeraldContainerLight
import com.zerovirus.app.data.local.ThemeMode
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.SecurityFinding

@Composable
fun riskColors(riskLevel: RiskLevel, themeMode: ThemeMode = ThemeMode.SYSTEM): Pair<Color, Color> {
    val isDark = when (themeMode) {
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }
    return when (riskLevel) {
        RiskLevel.SEGURO -> ShieldEmerald to if (isDark) ShieldEmeraldContainerDark else ShieldEmeraldContainerLight
        RiskLevel.PRECAUCION -> RiskCaution to if (isDark) RiskCautionContainerDark else RiskCautionContainerLight
        RiskLevel.PELIGROSO -> RiskDanger to if (isDark) RiskDangerContainerDark else RiskDangerContainerLight
    }
}

@Composable
fun RiskStatusBanner(
    riskLevel: RiskLevel,
    title: String,
    subtitle: String,
    scoreText: String,
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    modifier: Modifier = Modifier
) {
    val (accent, container) = riskColors(riskLevel, themeMode)
    val icon = when (riskLevel) {
        RiskLevel.SEGURO -> Icons.Rounded.CheckCircle
        RiskLevel.PRECAUCION -> Icons.Rounded.Warning
        RiskLevel.PELIGROSO -> Icons.Rounded.Error
    }

    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = container),
        shape = RoundedCornerShape(16.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = icon,
                contentDescription = riskLevel.label,
                tint = accent,
                modifier = Modifier.size(36.dp)
            )
            Spacer(modifier = Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(10.dp))
                    .background(accent.copy(alpha = 0.16f))
                    .padding(horizontal = 10.dp, vertical = 6.dp)
            ) {
                Text(
                    text = scoreText,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    color = accent
                )
            }
        }
    }
}

@Composable
fun FindingItemCard(
    finding: SecurityFinding,
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    modifier: Modifier = Modifier
) {
    val (accent, _) = riskColors(finding.severity, themeMode)
    val icon = when (finding.severity) {
        RiskLevel.SEGURO -> Icons.Rounded.CheckCircle
        RiskLevel.PRECAUCION -> Icons.Rounded.Warning
        RiskLevel.PELIGROSO -> Icons.Rounded.Error
    }

    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(14.dp)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(20.dp)
                )
                Text(
                    text = finding.title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f)
                )
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = finding.detail,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (finding.recommendation.isNotBlank()) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Recomendación: ${finding.recommendation}",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    color = accent
                )
            }
        }
    }
}
