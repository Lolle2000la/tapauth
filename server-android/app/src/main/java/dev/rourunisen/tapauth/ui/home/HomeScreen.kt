package dev.rourunisen.tapauth.ui.home

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import dev.rourunisen.tapauth.R
import dev.rourunisen.tapauth.data.AppConfiguration
import dev.rourunisen.tapauth.service.ServiceStatusManager

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(onStartScanning: () -> Unit, onViewDevices: () -> Unit, onSettings: () -> Unit) {
    val context = LocalContext.current
    val config = remember { AppConfiguration.getInstance(context) }
    val udpRunning by ServiceStatusManager.udpRunning.collectAsState(initial = config.udpRunning)
    val bleRunning by ServiceStatusManager.bleRunning.collectAsState(initial = config.bleRunning)

    Scaffold(topBar = { TopAppBar(title = { Text(stringResource(R.string.home_title)) }) }) {
        padding ->
        Column(
            modifier = Modifier.fillMaxSize().padding(padding).padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Spacer(modifier = Modifier.height(32.dp))

            // UDP Service Status Card
            Card(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text(
                            text = stringResource(R.string.home_udp_service),
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Text(
                            text =
                                when {
                                    !config.udpEnabled ->
                                        stringResource(R.string.home_status_disabled)
                                    udpRunning ->
                                        stringResource(R.string.home_port_running, config.udpPort)
                                    else ->
                                        stringResource(R.string.home_port_stopped, config.udpPort)
                                },
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            // BLE Service Status Card
            Card(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text(
                            text = stringResource(R.string.home_ble_server),
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Text(
                            text =
                                when {
                                    !config.bleEnabled ->
                                        stringResource(R.string.home_status_disabled)
                                    bleRunning -> stringResource(R.string.home_ble_advertising)
                                    else -> stringResource(R.string.home_status_stopped)
                                },
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            // Pair New Device Button
            Button(onClick = onStartScanning, modifier = Modifier.fillMaxWidth().height(56.dp)) {
                Text(
                    text = stringResource(R.string.home_pair_new_device),
                    style = MaterialTheme.typography.titleMedium,
                )
            }

            // View Paired Devices Button
            OutlinedButton(
                onClick = onViewDevices,
                modifier = Modifier.fillMaxWidth().height(56.dp),
            ) {
                Text(
                    text = stringResource(R.string.home_paired_devices),
                    style = MaterialTheme.typography.titleMedium,
                )
            }

            // Settings Button
            OutlinedButton(onClick = onSettings, modifier = Modifier.fillMaxWidth().height(56.dp)) {
                Text(
                    text = stringResource(R.string.home_settings),
                    style = MaterialTheme.typography.titleMedium,
                )
            }

            Spacer(modifier = Modifier.weight(1f))

            // Info Text
            Text(
                text = stringResource(R.string.home_tagline),
                style = MaterialTheme.typography.bodySmall,
                textAlign = TextAlign.Center,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 32.dp),
            )
        }
    }
}
