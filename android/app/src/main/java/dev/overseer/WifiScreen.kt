package dev.overseer

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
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

/** WiFi domain: nl80211 station stats + scan + softap evil-twin. */
@Composable
fun WifiScreen() {
    var status by remember { mutableStateOf<JsonObject?>(null) }
    var stations by remember { mutableStateOf<JsonObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun load() {
        scope.launch {
            val s = withContext(Dispatchers.IO) { DaemonClient.request("wifi.status") }
            val st = withContext(Dispatchers.IO) { DaemonClient.request("wifi.stations") }
            status = s.getOrNull()?.get("data")?.jsonObject
            stations = st.getOrNull()?.get("data")?.jsonObject
            error = if (status == null && stations == null) "daemon unreachable" else null
        }
    }
    fun act(cmd: String, args: String = "{}") {
        scope.launch {
            val r = withContext(Dispatchers.IO) { DaemonClient.request(cmd, args) }
            r.onSuccess { result = it.toString(); error = null }
                .onFailure { error = it.message }
        }
    }
    LaunchedEffect(Unit) { load() }

    Column(Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState())) {
        Text("WiFi", style = MaterialTheme.typography.headlineMedium)
        Text("nl80211: station stats, scan, softap evil-twin",
            style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        result?.let { Text(it, style = MaterialTheme.typography.bodySmall) }

        status?.let { d ->
            SectionHeader("Station")
            KV("ssid", d.s("ssid"))
            KV("bssid", d.s("bssid"))
            KV("signal", d.mbmDbm("signal_mbm"))
            KV("freq", "${d.s("freq_mhz")} MHz")
            KV("tx power", d.mbmDbm("tx_power_mbm"))
            KV("rates", "tx ${d.s("tx_rate_mbps")} / rx ${d.s("rx_rate_mbps")} Mbps")
        } ?: DashLine("Station")

        stations?.let { d ->
            val arr = d["stations"]?.jsonArray
            SectionHeader("Stations (${arr?.size ?: 0})")
            arr?.forEach { c ->
                val cs = c.jsonObject
                KV("sta", "${cs.s("mac")} ${cs.s("signal_mbm")}")
            }
        }

        SectionHeader("Controls")
        Row {
            Button(onClick = {
                act("wifi.ap.start",
                    """{"ssid":"overseer-ap","freq_mhz":2412}""")
            }) { Text("AP start") }
            Spacer(Modifier.height(0.dp))
            Button(onClick = { act("wifi.ap.stop") }) { Text("AP stop") }
            Button(onClick = { act("wifi.scan") }) { Text("Scan") }
        }
        Spacer(Modifier.height(12.dp))
        Button(onClick = { load() }) { Text("Refresh") }
    }
}