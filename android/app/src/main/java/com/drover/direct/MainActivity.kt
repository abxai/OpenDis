package com.drover.direct

import android.Manifest
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.button.MaterialButton

class MainActivity : AppCompatActivity() {

    private lateinit var statusPill: TextView
    private lateinit var toggleButton: MaterialButton
    private lateinit var errorText: TextView
    private lateinit var packagesText: TextView
    private lateinit var statDesyncs: TextView
    private lateinit var statUdpPackets: TextView
    private lateinit var statActiveFlows: TextView
    private lateinit var statTcpConns: TextView

    private val handler = Handler(Looper.getMainLooper())
    private val refreshRunnable = object : Runnable {
        override fun run() {
            refreshUi()
            handler.postDelayed(this, 1000L)
        }
    }

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) {
                DroverVpnService.requestStart(this)
            }
            refreshUi()
        }

    private val notifPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ -> }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        statusPill = findViewById(R.id.statusPill)
        toggleButton = findViewById(R.id.toggleButton)
        errorText = findViewById(R.id.errorText)
        packagesText = findViewById(R.id.packagesText)
        statDesyncs = findViewById(R.id.statDesyncs)
        statUdpPackets = findViewById(R.id.statUdpPackets)
        statActiveFlows = findViewById(R.id.statActiveFlows)
        statTcpConns = findViewById(R.id.statTcpConns)

        toggleButton.setOnClickListener {
            if (DroverVpnService.isRunning) {
                DroverVpnService.requestStop(this)
            } else {
                ensureNotificationPermission()
                val intent = VpnService.prepare(this)
                if (intent != null) {
                    vpnPermissionLauncher.launch(intent)
                } else {
                    DroverVpnService.requestStart(this)
                }
            }
            handler.postDelayed({ refreshUi() }, 150L)
        }
    }

    override fun onResume() {
        super.onResume()
        refreshUi()
        handler.postDelayed(refreshRunnable, 1000L)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(refreshRunnable)
    }

    private fun ensureNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun refreshUi() {
        val running = DroverVpnService.isRunning
        val detected = DroverVpnService.detectInstalledDiscordPackages(packageManager)

        if (running) {
            statusPill.text = getString(R.string.status_active)
            statusPill.backgroundTintList = ColorStateList.valueOf(Color.parseColor("#16A34A"))
            statusPill.setTextColor(Color.WHITE)
            toggleButton.text = getString(R.string.action_disconnect)
            toggleButton.backgroundTintList = ColorStateList.valueOf(Color.parseColor("#DC2626"))
            toggleButton.setTextColor(Color.WHITE)
        } else {
            statusPill.text = getString(R.string.status_idle)
            statusPill.backgroundTintList = ColorStateList.valueOf(Color.parseColor("#23302C"))
            statusPill.setTextColor(Color.parseColor("#94A39D"))
            toggleButton.text = getString(R.string.action_connect)
            toggleButton.backgroundTintList = ColorStateList.valueOf(Color.parseColor("#22C55E"))
            toggleButton.setTextColor(Color.parseColor("#07120B"))
        }

        val err = DroverVpnService.lastError
        if (err.isNullOrBlank()) {
            errorText.visibility = View.GONE
        } else {
            errorText.visibility = View.VISIBLE
            errorText.text = err
        }

        packagesText.text = if (detected.isEmpty()) {
            getString(R.string.packages_none)
        } else {
            detected.joinToString("\n") { "• $it" }
        }

        val stats = NativeBridge.nativeGetStats()
        if (stats.size >= 4) {
            statUdpPackets.text = stats[0].toString()
            statDesyncs.text = stats[1].toString()
            statTcpConns.text = stats[2].toString()
            statActiveFlows.text = stats[3].toString()
        }
    }
}
