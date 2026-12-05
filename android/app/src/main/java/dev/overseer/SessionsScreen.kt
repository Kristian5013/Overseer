package dev.overseer

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.jsonPrimitive

/**
 * Session control: query session.status, start/stop a named session. The
 * daemon's session engine records the mutations + undoes them on stop, so
 * Start/Stop drives the live apply/restore cycle from the UI.
 */
@Composable
fun SessionsScreen() {
    var active by remember { mutableStateOf<Boolean?>(null) }
    var detail by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("app-session") }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun load() {
        scope.launch {
            val r = withContext(Dispatchers.IO) { DaemonClient.request("session.status") }
            r.onSuccess { obj ->
                active = obj["active"]?.jsonPrimitive?.content == "true"
                detail = obj.toString()
                error = null
            }.onFailure { error = it.message }
        }
    }
    fun start() {
        scope.launch {
            val r = withContext(Dispatchers.IO) {
                DaemonClient.request("session.start", "{\"name\":\"$name\"}")
            }
            r.onFailure { error = "start: ${it.message}" }
            load()
        }
    }
    fun stop() {
        scope.launch {
            val r = withContext(Dispatchers.IO) { DaemonClient.request("session.stop") }
            r.onFailure { error = "stop: ${it.message}" }
            load()
        }
    }
    LaunchedEffect(Unit) { load() }

    Column(
        Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState()),
    ) {
        Text("Sessions", style = MaterialTheme.typography.headlineMedium)
        Text("session state / apply-restore", style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(16.dp))
        Text("active: ${active ?: "?"}", style = MaterialTheme.typography.titleMedium)
        error?.let {
            Spacer(Modifier.height(8.dp))
            Text(it, color = MaterialTheme.colorScheme.error)
        }
        Spacer(Modifier.height(12.dp))
        OutlinedTextField(value = name, onValueChange = { name = it },
            label = { Text("session name") }, singleLine = true)
        Spacer(Modifier.height(12.dp))
        Row {
            Button(onClick = { start() }) { Text("Start") }
            Spacer(Modifier.width(12.dp))
            Button(onClick = { stop() }) { Text("Stop") }
        }
        Spacer(Modifier.height(12.dp))
        Button(onClick = { load() }) { Text("Refresh") }
        Spacer(Modifier.height(16.dp))
        Text("status:", style = MaterialTheme.typography.titleSmall)
        Text(detail, style = MaterialTheme.typography.bodySmall)
    }
}