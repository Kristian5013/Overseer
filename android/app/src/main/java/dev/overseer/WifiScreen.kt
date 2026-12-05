package dev.overseer

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject

/**
 * WiFi domain — the nl80211 arsenal: live station stats, a scan of nearby
 * networks (each one-tap joinable), the channel survey, and softAP
 * evil-twin start/stop.
 */
@Composable
fun WifiScreen() {
    var status by remember { mutableStateOf<JsonObject?>(null) }
    var scan by remember { mutableStateOf<JsonObject?>(null) }
    var survey by remember { mutableStateOf<JsonObject?>(null) }
    var apSsid by remember { mutableStateOf("overseer-ap") }
    var error by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun load() {
        scope.launch {
            val s = withContext(Dispatchers.IO) { DaemonClient.request("wifi.status") }
            val sc = withContext(Dispatchers.IO) { DaemonClient.request("wifi.scan") }
            val sv = withContext(Dispatchers.IO) { DaemonClient.request("wifi.survey") }
            status = s.getOrNull()?.get("data")?.jsonObject
            scan = sc.getOrNull()?.get("data")?.jsonObject
            survey = sv.getOrNull()?.get("data")?.jsonObject
            error = if (status == null && scan == null) "daemon unreachable" else null
        }
    }
    fun act(cmd: String, args: String = "{}") {
        scope.launch {
            withContext(Dispatchers.IO) { DaemonClient.request("session.start", """{"name":"auto"}""") }
            val r = withContext(Dispatchers.IO) { DaemonClient.request(cmd, args) }
            r.onSuccess { result = it.toString(); error = null }
                .onFailure { error = it.message }
        }
    }
    LaunchedEffect(Unit) { load() }

    Column(Modifier.fillMaxSize().padding(20.dp).verticalScroll(rememberScrollState())) {
        Text("WiFi", style = MaterialTheme.typography.headlineMedium)
        Text("nl80211: station, scan + join, survey, softAP evil-twin",
            style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        result?.let { Text(it, style = MaterialTheme.typography.bodySmall) }

        status?.let { d ->
            ToolCard("Station") {
                KV("ssid", d.s("ssid"))
                KV("signal", d.mbmDbm("signal_mbm"))
                KV("freq", "${d.s("freq_mhz")} MHz")
                KV("rates", "tx ${d.s("tx_rate_mbps")} / rx ${d.s("rx_rate_mbps")} Mbps")
            }
        } ?: DashLine("Station")

        scan?.let { d ->
            val bss = d["bss"]?.jsonArray
            ToolCard("Nearby networks (${bss?.size ?: 0})") {
                bss?.take(12)?.forEach { c ->
                    val cs = c.jsonObject
                    Row(Modifier.fillMaxWidth()) {
                        Text(
                            "${cs.s("ssid")}  ${cs.mbmDbm("signal_mbm")}  " +
                            "${cs.s("freq_mhz")} MHz",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f),
                        )
                        Button(onClick = {
                            act("wifi.connect", """{"ssid":"${cs.s("ssid")}"}""")
                        }) { Text("join", fontSize = 11.sp) }
                    }
                }
            }
        }

        survey?.let { d ->
            val ch = d["channels"]?.jsonArray
            ToolCard("Channel survey (${ch?.size ?: 0})") {
                ch?.take(8)?.forEach { c ->
                    val cs = c.jsonObject
                    Text("  ${cs.s("freq_mhz")} MHz  busy ${cs.s("busy_ms")} ms  " +
                        "noise ${cs.s("noise_mbm")}",
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        ToolCard("SoftAP (evil-twin)") {
            OutlinedTextField(value = apSsid, onValueChange = { apSsid = it },
                label = { Text("AP ssid") }, singleLine = true)
            Spacer(Modifier.height(8.dp))
            Row {
                Button(onClick = {
                    act("wifi.ap.start",
                        """{"ifname":"ovsap0","ssid":"$apSsid"}""")
                }) { Text("AP start") }
                Button(onClick = { act("wifi.ap.stop") }) { Text("AP stop") }
            }
            Text("softAP vif — the evil-twin broadcast AP.",
                style = MaterialTheme.typography.bodySmall)
        }

        Spacer(Modifier.height(12.dp))
        Button(onClick = { load() }) { Text("Refresh") }
    }
}