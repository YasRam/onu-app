package com.hg8145v5.manager.data

import android.content.Context
import com.hg8145v5.manager.watch.WatchLogic

/** One saved router. The first one has id "" so data saved by older versions stays with it. */
data class RouterEntry(val id: String, val name: String, val ip: String)

/** The list of routers and which one the app is working with. No passwords in here. */
class RouterBook(context: Context) {
    private val p = context.applicationContext.getSharedPreferences("onu_routers", Context.MODE_PRIVATE)

    fun all(): List<RouterEntry> =
        decode(p.getString("list", "")!!).ifEmpty { listOf(RouterEntry("", "", "")) }

    var current: String
        get() = p.getString("current", "")!!.let { id -> if (all().any { it.id == id }) id else all().first().id }
        set(v) = p.edit().putString("current", v).apply()

    /** A new empty entry, to be filled in by its first login. */
    fun add(name: String, ip: String): String {
        val id = "r" + System.currentTimeMillis()
        save(all() + RouterEntry(id, WatchLogic.cleanName(name), ip))
        return id
    }

    fun update(id: String, name: String? = null, ip: String? = null) = save(all().map {
        if (it.id != id) it
        else it.copy(name = name?.let(WatchLogic::cleanName) ?: it.name, ip = ip ?: it.ip)
    })

    fun remove(id: String) = save(all().filter { it.id != id })

    private fun save(l: List<RouterEntry>) = p.edit().putString("list", encode(l)).apply()

    companion object {
        /** Preference file of one router, e.g. "onu_watch" for the first and "onu_watch_r17…" for others. */
        fun file(base: String, id: String) = if (id.isEmpty()) base else "${base}_$id"

        fun encode(l: List<RouterEntry>) = l.joinToString("\n") { "${it.id}\t${it.ip}\t${it.name}" }

        fun decode(s: String) = s.split('\n').map { it.split('\t') }.filter { it.size == 3 }
            .map { RouterEntry(it[0], it[2], it[1]) }

        /**
         * Which saved router is the phone connected to? The address alone is not enough (most homes
         * use the same one), so a router with a known certificate must also present it.
         * @param seen certificate presented right now, null when it could not be read
         */
        fun match(
            all: List<RouterEntry>, pins: Map<String, String?>, gateway: String?, seen: String?, current: String
        ): RouterEntry? {
            val here = all.filter { it.ip == gateway && (pins[it.id] == null || pins[it.id] == seen) }
            return here.firstOrNull { it.id == current } ?: here.firstOrNull { pins[it.id] != null } ?: here.firstOrNull()
        }
    }
}
