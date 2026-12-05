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

/**
 * Cell domain — the client-side arsenal: service / signal / neighbour cells /
 * SIM / SMS-OTP, plus force-RAT, mobile data, IMS and modem-restart control.
 * (IMEI / QMI / SIM-APDU are binder/HAL-bound, not daemon.)
 */
@Composable
fun CellScreen() {
    var status by remember { mutableStateOf<JsonObject?>(null) }
    var signal by remember { mutableStateOf<JsonObject?>(null) }
    var cells by remember { mutableStateOf<JsonObject?>(null) }
    var sim by remember { mutableStateOf<JsonObject?>(null) }
    var sms by remember { mutableStateOf<JsonObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun load() {
        scope.launch {
            val s = withContext(Dispatchers.IO) { DaemonClient.request("cell.status") }
            val g = withContext(Dispatchers.IO) { DaemonClient.request("cell.signal") }
            val cl = withContext(Dispatchers.IO) { DaemonClient.request("cell.cells") }
            val si = withContext(Dispatchers.IO) { DaemonClient.request("cell.sim") }
            val m = withContext(Dispatchers.IO) { DaemonClient.request("cell.sms") }
            status = s.getOrNull()?.get("data")?.jsonObject
            signal = g.getOrNull()?.get("data")?.jsonObject
            cells = cl.getOrNull()?.get("data")?.jsonObject
            sim = si.getOrNull()?.get("data")?.jsonObject
            sms = m.getOrNull()?.get("data")?.jsonObject
            error = if (status == null && signal == null) "daemon unreachable" else null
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
        Text("Cell", style = MaterialTheme.typography.headlineMedium)
        Text("service, signal, cells, SIM, SMS OTP, force RAT",
            style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        result?.let { Text(it, style = MaterialTheme.typography.bodySmall) }

        status?.let { d ->
            ToolCard("Service") {
                KV("operator", d.s("operator"))
                KV("RAT", "${d.s("rat_voice")} / ${d.s("rat_data")}")
                KV("reg", d.s("voice_reg"))
                KV("mcc/mnc", "${d.s("mcc")}/${d.s("mnc")}")
            }
        } ?: DashLine("Service")

        signal?.let { d ->
            ToolCard("Signal") {
                KV("rssi", d.s("rssi"))
                KV("rsrp", d.s("rsrp"))
                KV("rsrq", d.s("rsrq"))
                KV("level", d.s("level"))
            }
        } ?: DashLine("Signal")

        cells?.let { d ->
            val arr = d["cells"]?.jsonArray
            ToolCard("Cells (${arr?.size ?: 0})") {
                arr?.take(8)?.forEach { c ->
                    val cs = c.jsonObject
                    Text("  • ${cs.s("registered")}  band ${cs.s("bands")}  " +
                        "rsrp ${cs.s("rsrp")}  lvl ${cs.s("level")}",
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        sim?.let { d ->
            ToolCard("SIM") {
                KV("active modems", d.s("active_modems"))
                KV("default sub", d.s("default_sub"))
                KV("iccid", d.s("iccid_slot0"))
            }
        }

        sms?.let { d ->
            val msgs = d["messages"]?.jsonArray
            ToolCard("SMS / OTP (${msgs?.size ?: 0})") {
                msgs?.take(6)?.forEach { c ->
                    val cs = c.jsonObject
                    Text("  • ${cs.s("address")}",
                        style = MaterialTheme.typography.bodySmall)
                    Text("    ${cs.s("body")}",
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        ToolCard("Controls") {
            SubHeader("Force RAT")
            Row {
                Button(onClick = {
                    act("cell.network-types", """{"mask":"00000001000000000000"}""")
                }) { Text("LTE") }
                Button(onClick = {
                    act("cell.network-types", """{"mask":"10000000000000000000"}""")
                }) { Text("NR") }
                Button(onClick = {
                    act("cell.network-types", """{"mask":"10001101001110000111"}""")
                }) { Text("Full") }
            }
            SubHeader("Mobile data")
            Row {
                Button(onClick = { act("cell.data", """{"state":"on"}""") }) { Text("On") }
                Button(onClick = { act("cell.data", """{"state":"off"}""") }) { Text("Off") }
            }
            SubHeader("IMS / modem")
            Row {
                Button(onClick = { act("cell.ims", """{"state":"on"}""") }) { Text("IMS on") }
                Button(onClick = { act("cell.ims", """{"state":"off"}""") }) { Text("IMS off") }
                Button(onClick = { act("cell.modem", """{"action":"restart"}""") }) { Text("Restart") }
            }
            Text("network-types / data are session-gated — start a session first.",
                style = MaterialTheme.typography.bodySmall)
        }

        Spacer(Modifier.height(12.dp))
        Button(onClick = { load() }) { Text("Refresh") }
    }
}

@Composable
private fun SubHeader(t: String) {
    Text(t, style = MaterialTheme.typography.titleSmall,
        modifier = Modifier.padding(top = 8.dp, bottom = 2.dp))
}