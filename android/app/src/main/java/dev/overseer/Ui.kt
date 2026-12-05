package dev.overseer

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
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

/** A Material3 Card section — the serious-UI building block for the domain
 * tool panels (a titled card around reads/controls). */
@Composable
fun ToolCard(title: String, modifier: Modifier = Modifier,
             content: @Composable ColumnScope.() -> Unit) {
    Card(modifier = modifier.fillMaxWidth().padding(vertical = 6.dp)) {
        Column(Modifier.padding(16.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            content()
        }
    }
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