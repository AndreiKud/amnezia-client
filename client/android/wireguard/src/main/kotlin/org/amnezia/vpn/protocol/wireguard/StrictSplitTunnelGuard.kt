package org.amnezia.vpn.protocol.wireguard

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.system.OsConstants
import org.amnezia.awg.GoBackend
import org.amnezia.vpn.protocol.VpnStartException
import org.amnezia.vpn.util.net.parseInetAddress
import java.net.InetSocketAddress

private const val SPLIT_TUNNEL_DISABLED = 0
private const val SPLIT_TUNNEL_INCLUDE = 1
private const val SPLIT_TUNNEL_EXCLUDE = 2
private const val PER_USER_RANGE = 100_000
private const val FIRST_SDK_SANDBOX_UID = 20_000
private const val LAST_SDK_SANDBOX_UID = 29_999
private const val SDK_SANDBOX_UID_OFFSET = 10_000

internal class StrictSplitTunnelGuard private constructor(
    private val connectivityManager: ConnectivityManager,
    private val includeOnly: Boolean,
    private val appIds: Set<Int>,
) : GoBackend.UidFilter {

    override fun allow(network: String, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false
        val protocol = when (network) {
            "tcp" -> OsConstants.IPPROTO_TCP
            "udp" -> OsConstants.IPPROTO_UDP
            else -> return false
        }
        val uid = try {
            connectivityManager.getConnectionOwnerUid(
                protocol,
                InetSocketAddress(parseInetAddress(srcIp), srcPort),
                InetSocketAddress(parseInetAddress(dstIp), dstPort),
            )
        } catch (_: Exception) {
            return false
        }
        if (uid < 0) return false
        return (appIdOf(uid) in appIds) == includeOnly
    }

    companion object {
        fun create(context: Context, mode: Int, config: WireguardConfig): StrictSplitTunnelGuard? {
            if (mode == SPLIT_TUNNEL_DISABLED) return null
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                throw VpnStartException("Strict app split tunneling requires Android 10 or later")
            }
            val packages = when (mode) {
                SPLIT_TUNNEL_INCLUDE -> config.includedApplications
                SPLIT_TUNNEL_EXCLUDE -> config.excludedApplications
                else -> throw VpnStartException("Invalid app split tunneling mode")
            }
            if (mode == SPLIT_TUNNEL_INCLUDE && packages.isEmpty()) {
                throw VpnStartException("No applications selected for app split tunneling")
            }
            val appIds = packages.mapTo(HashSet()) {
                appIdOf(context.packageManager.getPackageUid(it, 0))
            }
            val connectivityManager = context.getSystemService(ConnectivityManager::class.java)
                ?: throw VpnStartException("Connection owner lookup is unavailable")
            return StrictSplitTunnelGuard(connectivityManager, mode == SPLIT_TUNNEL_INCLUDE, appIds)
        }

        private fun appIdOf(uid: Int): Int {
            val appId = uid % PER_USER_RANGE
            return if (appId in FIRST_SDK_SANDBOX_UID..LAST_SDK_SANDBOX_UID) {
                appId - SDK_SANDBOX_UID_OFFSET
            } else {
                appId
            }
        }
    }
}
