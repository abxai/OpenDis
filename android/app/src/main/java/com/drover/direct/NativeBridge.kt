package com.drover.direct

import android.net.VpnService

object NativeBridge {
    init {
        System.loadLibrary("drover_direct")
    }

    external fun nativeStart(
        tunFd: Int,
        vpnService: VpnService,
        customDecoy: ByteArray?
    ): Boolean

    external fun nativeStop()

    /**
     * Returns [udpPackets, udpDesyncs, tcpConnections, activeUdpFlows].
     */
    external fun nativeGetStats(): LongArray
}
