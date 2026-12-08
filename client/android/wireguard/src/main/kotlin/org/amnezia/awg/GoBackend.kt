package org.amnezia.awg

object GoBackend {
    external fun awgGetConfig(handle: Int): String?
    external fun awgTurnOff(handle: Int)
    external fun awgTurnOn(ifName: String, tunFd: Int, settings: String): Int
    external fun awgVersion(): String
    external fun awgSetUidFilter(filter: UidFilter?): Int
    external fun awgSetSocketPreparer(preparer: SocketPreparer?): Int

    fun interface SocketPreparer {
        fun prepare(fd: Int): Boolean
    }

    fun interface UidFilter {
        fun allow(network: String, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int): Boolean
    }
}
