package com.drover.direct

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat

class DroverVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.drover.direct.ACTION_START"
        const val ACTION_STOP = "com.drover.direct.ACTION_STOP"
        private const val CHANNEL_ID = "drover_direct_vpn"
        private const val NOTIF_ID = 1001

        val DISCORD_PACKAGES = listOf(
            "com.discord",
            "com.discord.beta",
            "com.discord.canary",
            "com.aliucord"
        )

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var lastError: String? = null
            private set

        @Volatile
        var activePackages: List<String> = emptyList()
            private set

        fun detectInstalledDiscordPackages(pm: PackageManager): List<String> {
            return DISCORD_PACKAGES.filter { pkg ->
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getPackageInfo(pkg, 0)
                    }
                    true
                } catch (_: PackageManager.NameNotFoundException) {
                    false
                }
            }
        }

        fun requestStart(context: Context) {
            val intent = Intent(context, DroverVpnService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun requestStop(context: Context) {
            val intent = Intent(context, DroverVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> stopVpn()
            ACTION_START, null -> startVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        if (isRunning) return
        lastError = null

        if (prepare(this) != null) {
            lastError = getString(R.string.err_vpn_permission)
            stopSelf()
            return
        }

        val installed = detectInstalledDiscordPackages(packageManager)
        if (installed.isEmpty()) {
            lastError = getString(R.string.err_no_discord)
            stopSelf()
            return
        }

        ensureNotificationChannel()
        val notification = buildNotification(installed.size)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIF_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIF_ID, notification)
        }

        val builder = Builder()
            .setSession("OpenDis")
            .setMtu(1500)
            .addAddress("10.120.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .addDnsServer("8.8.8.8")

        for (pkg in installed) {
            try {
                builder.addAllowedApplication(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
                // Skip if removed between detection and establish.
            }
        }

        val pfd = builder.establish()
        if (pfd == null) {
            lastError = getString(R.string.err_establish_failed)
            stopVpn()
            return
        }

        val started = NativeBridge.nativeStart(pfd.detachFd(), this, null)
        if (!started) {
            lastError = getString(R.string.err_native_start_failed)
            stopVpn()
            return
        }

        activePackages = installed
        isRunning = true
        refreshTile()
    }

    private fun stopVpn() {
        NativeBridge.nativeStop()
        isRunning = false
        activePackages = emptyList()
        refreshTile()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        if (isRunning) {
            NativeBridge.nativeStop()
            isRunning = false
            activePackages = emptyList()
            refreshTile()
        }
        super.onDestroy()
    }

    private fun refreshTile() {
        try {
            TileService.requestListeningState(
                this,
                ComponentName(this, DroverTileService::class.java)
            )
        } catch (_: Exception) {
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.notif_channel_desc)
            }
            mgr.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(appCount: Int): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, DroverVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_opendis_tile)
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(getString(R.string.notif_body, appCount))
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.action_disconnect), stopIntent)
            .build()
    }
}
