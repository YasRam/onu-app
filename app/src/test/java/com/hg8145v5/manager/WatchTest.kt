package com.hg8145v5.manager

import com.hg8145v5.manager.data.Gear
import com.hg8145v5.manager.data.GearStore
import com.hg8145v5.manager.data.RouterBook
import com.hg8145v5.manager.data.RouterEntry
import com.hg8145v5.manager.data.UsageMath
import com.hg8145v5.manager.net.Device
import com.hg8145v5.manager.net.RouterApi
import com.hg8145v5.manager.watch.WatchLogic
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WatchTest {
    private fun dev(mac: String, name: String, ip: String = "192.168.100.9") = Device(name, ip, mac, "WIFI", true)
    private val hour = 3_600_000L

    @Test fun onlyUnknownDevicesAreReported() {
        val live = listOf(dev("AA", "laptop"), dev("BB", "tv"), dev("CC", "bad"), dev("DD", "me", "192.168.100.2"), dev("EE", "guest"))
        val found = WatchLogic.strangers(live, mapOf("AA" to "laptop"), mapOf("BB" to "TV"), setOf("CC"), setOf("192.168.100.2"))
        assertEquals(listOf("EE"), found.map { it.device.mac })
        assertNull(found[0].sameNameAs)
    }

    @Test fun newMacWithKnownNameIsStillReportedAndSuggestsTheOwner() {
        val found = WatchLogic.strangers(listOf(dev("NEW", "S24-Ultra")), mapOf("OLD" to "s24-ultra"),
            mapOf("OLD" to "Yasser"), emptySet(), emptySet())
        assertEquals("Yasser", found.single().sameNameAs)
    }

    @Test fun deviceWithoutIpIsNeverTakenForThisPhone() =
        assertFalse(WatchLogic.isOwn(dev("A", "x", ""), setOf("")))

    @Test fun remindersAreSpacedOut() {
        assertTrue(WatchLogic.shouldNotify(null, 0))
        assertFalse(WatchLogic.shouldNotify(0, hour))
        assertTrue(WatchLogic.shouldNotify(0, 12 * hour))
        assertTrue(WatchLogic.shouldNotify(10 * hour, hour))      // phone clock moved back
    }

    @Test fun namesSurviveStorage() {
        assertEquals("a b c", WatchLogic.cleanName(" a,b=c\n"))
        val m = mapOf("AA:BB" to "موبايل ياسر", "CC" to "a=b,c")
        assertEquals(m, WatchLogic.decode(WatchLogic.encode(m)))
        assertEquals(emptyMap<String, String>(), WatchLogic.decode(""))
    }

    @Test fun filterModeIsNeverGuessed() {
        assertEquals(false, RouterApi.macFilterIsWhitelist("var Mode = '0';"))
        assertEquals(true, RouterApi.macFilterIsWhitelist("var Mode = '1';"))
        assertEquals(true, RouterApi.macFilterIsWhitelist("var WhiteList = 1;"))
        assertNull(RouterApi.macFilterIsWhitelist("var CfgMode = 'TEDATA2'; var enableFilter = '1';"))
    }

    @Test fun usageBetweenReadings() {
        assertEquals(50L, UsageMath.delta(100, 150, 12 * hour, 90_000))
        assertEquals(30L, UsageMath.delta(100, 30, 12 * hour, 3_600))        // restarted
        assertEquals(500L, UsageMath.delta(100, 500, 12 * hour, 3_600))      // restarted, already past the old value
        assertEquals(15L, UsageMath.delta((1L shl 32) - 5, 10, hour, 90_000)) // 32-bit counter rolled over
        assertEquals(10L, UsageMath.delta(6_000_000_000, 10, hour, 90_000))
        assertEquals(50L, UsageMath.delta(100, 150, hour, -1))               // uptime unreadable
    }

    @Test fun theRouterOfTheCurrentNetworkIsPicked() {
        val home = RouterEntry("", "Home", "192.168.100.1"); val work = RouterEntry("r1", "Work", "192.168.100.1")
        val other = RouterEntry("r2", "Other", "192.168.1.1"); val all = listOf(home, work, other)
        val pins = mapOf("" to "aa", "r1" to "bb", "r2" to null)
        assertEquals(work, RouterBook.match(all, pins, "192.168.100.1", "bb", ""))
        assertEquals(home, RouterBook.match(all, pins, "192.168.100.1", "aa", "r1"))
        assertEquals(other, RouterBook.match(all, pins, "192.168.1.1", null, ""))
        assertNull(RouterBook.match(all, pins, "192.168.100.1", "stranger", ""))
        assertNull(RouterBook.match(all, pins, "10.0.0.1", "aa", ""))
        assertEquals(work, RouterBook.match(all, mapOf("" to "aa", "r1" to "aa"), "192.168.100.1", "aa", "r1"))
        assertEquals(all, RouterBook.decode(RouterBook.encode(all)))
    }

    @Test fun equipmentAddresses() {
        assertEquals("https://10.0.0.5", GearStore.cleanUrl(" 10.0.0.5 "))
        assertEquals("http://10.0.0.5:8088/x", GearStore.cleanUrl("http://10.0.0.5:8088/x"))
        assertNull(GearStore.cleanUrl("")); assertNull(GearStore.cleanUrl("intent://x")); assertNull(GearStore.cleanUrl("a b"))
        assertEquals("10.0.0.5" to 443, GearStore.hostPort("https://10.0.0.5"))
        assertEquals("10.0.0.5" to 8043, GearStore.hostPort("https://10.0.0.5:8043/login"))
        val l = listOf(Gear("ap", "Floor 2", "https://10.0.0.5"))
        assertEquals(l, GearStore.decode(GearStore.encode(l)))
    }
}
