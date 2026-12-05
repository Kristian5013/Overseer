package dev.overseer

import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Shared UI bits for the domain screens. */

@Composable
fun SectionHeader(t: String) {
    Text(t, style = MaterialTheme.typography.titleMedium,
        modifier = Modifier.padding(top = 14.dp, bottom = 2.dp))
}

@Composable
fun KV(k: String, v: String) {
    Text("$k: $v", style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.padding(start = 4.dp))
}

@Composable
fun DashLine(name: String) {
    SectionHeader(name)
    Text("—", style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.padding(start = 4.dp))
}

/** A JsonObject field as a string ("?" if absent). */
fun JsonObject.s(key: String): String =
    this[key]?.jsonPrimitive?.content ?: "?"

/** signal_*_mbm / tx_power_mbm are hundredths of a dBm; render as dBm. */
fun JsonObject.mbmDbm(key: String): String {
    val v = this[key]?.jsonPrimitive?.content?.toFloatOrNull() ?: return "?"
    return String.format("%.1f dBm", v / 100.0)
}