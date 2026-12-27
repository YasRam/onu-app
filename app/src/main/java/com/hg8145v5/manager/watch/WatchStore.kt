package com.hg8145v5.manager.watch

import android.content.Context
import com.hg8145v5.manager.data.CredStore
import com.hg8145v5.manager.data.RouterBook
import com.hg8145v5.manager.net.Device

/** State of the new-device watch. Nothing here is secret: the password stays in [CredStore]. */
class WatchStore(context: Context, val router: String = RouterBook(context).current) {
    private val ctx = context.applicationContext
    private val p = ctx.getSharedPreferences(RouterBook.file("onu_watch", router), Context.MODE_PRIVATE)
    private val app = ctx.getSharedPreferences("onu_watch", Context.MODE_PRIVATE)
    private val creds = CredStore(ctx, router)

    /** One switch for all routers. */
    var enabled: Boolean
        get() = app.getBoolean("enabled", false)
        set(v) = app.edit().putBoolean("enabled", v).apply()

    /** SHA-256 of the home router's certificate, learned at a login the user made by hand. */
    var certPin: String?
        get() = p.getString("cert_pin", null)
        set(v) = p.edit().putString("cert_pin", v).apply()

    var lastCheck: Long
        get() = p.getLong("last_check", 0L)
        set(v) = p.edit().putLong("last_check", v).apply()

    /** Refused logins in a row: background checks stop at [MAX_REJECTS] so the router never locks out. */
    var rejects: Int
        get() = p.getInt("rejects", 0)
        set(v) = p.edit().putInt("rejects", v).apply()

    val lang: String get() = creds.lang

    fun labels(): Map<String, String> = creds.aliases.split(',').filter { '=' in it }
        .associate { it.substringBefore('=') to it.substringAfter('=') }

    fun approve(mac: String, name: String) = synchronized(LOCK) {
        putMap("known", getMap("known") + (mac.uppercase() to name))
        putMap("notified", getMap("notified") - mac.uppercase())
    }

    fun setLabel(mac: String, routerName: String, label: String) = synchronized(LOCK) {
        val all = labels() + (mac.uppercase() to label)
        creds.aliases = all.entries.joinToString(",") { "${it.key}=${it.value}" }
        approve(mac, routerName)
    }

    /**
     * Compare the router's list with the approved devices and announce the new ones.
     * The very first list is taken as "already ours": [baseline] is approved silently.
     * @return how many unapproved devices there are
     */
    fun process(live: List<Device>, baseline: List<Device>, blocked: Set<String>, ownIps: Set<String>): Int =
        synchronized(LOCK) {
            if (live.isEmpty()) return 0
            val now = System.currentTimeMillis()
            lastCheck = now
            if (!p.getBoolean("baseline_done", false)) {
                putMap("known", getMap("known") + (baseline + live).associate { it.mac to it.name })
                p.edit().putBoolean("baseline_done", true).apply()
                return 0
            }
            val known = getMap("known")
            val own = live.filter { WatchLogic.isOwn(it, ownIps) && it.mac !in known }
            if (own.isNotEmpty()) putMap("known", known + own.associate { it.mac to it.name })

            val found = WatchLogic.strangers(live, known, labels(), blocked, ownIps)
            val told = getMap("notified").toMutableMap()
            for (s in found) {
                if (!WatchLogic.shouldNotify(told[s.device.mac]?.toLongOrNull(), now)) continue
                if (WatchNotifier.stranger(ctx, lang, router, s)) told[s.device.mac] = now.toString()
            }
            putMap("notified", told)
            return found.size
        }

    private fun getMap(k: String) = WatchLogic.decode(p.getString(k, "")!!)
    private fun putMap(k: String, m: Map<String, String>) =
        p.edit().putString(k, WatchLogic.encode(m)).apply()

    companion object {
        const val MAX_REJECTS = 2
        private val LOCK = Any()
    }
}
