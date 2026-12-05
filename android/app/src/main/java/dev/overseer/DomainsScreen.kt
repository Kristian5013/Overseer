package dev.overseer

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Live state of each domain, queried from overseerd (wifi/bt/cell/net). */
@Composable
fun DomainsScreen() {
    var wifi by remember { mutableStateOf<JsonObject?>(null) }
    var bt by remember { mutableStateOf<JsonObject?>(null) }
    var cell by remember { mutableStateOf<JsonObject?>(null) }
    var net by remember { mutableStateOf<JsonObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun load() {
        scope.launch {
            val w = withContext(Dispatchers.IO) { DaemonClient.request("wifi.status") }
            val b = withContext(Dispatchers.IO) { DaemonClient.request("bt.status") }
            val c = withContext(Dispatchers.IO) { DaemonClient.request("cell.status") }
            val n = withContext(Dispatchers.IO) { DaemonClient.request("net.status") }
            wifi = w.getOrNull()?.get("data")?.jsonObject
            bt = b.getOrNull()?.get("data")?.jsonObject
            cell = c.getOrNull()?.get("data")?.jsonObject
            net = n.getOrNull()?.get("data")?.jsonObject
            error = if (wifi == null && bt == null && cell == null && net == null)
                "daemon unreachable" else null
        }
    }
    LaunchedEffect(Unit) { load() }

    Column(
        Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState()),
    ) {
        Text("Domains", style = MaterialTheme.typography.headlineMedium)
        Text("live domain states", style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(12.dp))
        error?.let {
            Text(it, color = MaterialTheme.colorScheme.error)
            Spacer(Modifier.height(8.dp))
        }

        wifi?.let { d ->
            Header("WiFi")
            KV("ssid", d.s("ssid"))
            KV("signal", d.mbmDbm("signal_mbm"))
            KV("freq", "${d.s("freq_mhz")} MHz")
            KV("rates", "tx ${d.s("tx_rate_mbps")} / rx ${d.s("rx_rate_mbps")} Mbps")
        } ?: Line("WiFi", "—")

        bt?.let { d ->
            Header("Bluetooth")
            KV("state", d.s("state"))
            KV("name", d.s("name"))
            KV("uptime", d.s("uptime"))
        } ?: Line("Bluetooth", "—")

        cell?.let { d ->
            Header("Cell")
            KV("operator", d.s("operator"))
            KV("RAT", "${d.s("rat_voice")} / ${d.s("rat_data")}")
            KV("reg", d.s("voice_reg"))
        } ?: Line("Cell", "—")

        net?.let { d ->
            Header("Net")
            KV("dev", d.s("dev"))
            KV("qdiscs", (d["qdiscs"]?.jsonArray?.size ?: 0).toString())
        } ?: Line("Net", "—")

        Spacer(Modifier.height(16.dp))
        Button(onClick = { load() }) { Text("Refresh") }
    }
}

@Composable
private fun Header(t: String) {
    Text(t, style = MaterialTheme.typography.titleMedium,
        modifier = Modifier.padding(top = 12.dp))
}

@Composable
private fun KV(k: String, v: String) {
    Text("$k: $v", style = MaterialTheme.typography.bodyMedium)
}

@Composable
private fun Line(name: String, dash: String) {
    Header(name)
    Text(dash, style = MaterialTheme.typography.bodyMedium)
}

private fun JsonObject.s(key: String): String =
    this[key]?.jsonPrimitive?.content ?: "?"

/** signal_*_mbm is hundredths of a dBm; render as dBm. */
private fun JsonObject.mbmDbm(key: String): String {
    val v = this[key]?.jsonPrimitive?.content?.toFloatOrNull() ?: return "?"
    return String.format("%.1f dBm", v / 100.0)
}